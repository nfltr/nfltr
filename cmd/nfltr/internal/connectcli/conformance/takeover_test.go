// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestOrgTakeoverKeepsOpenStream: a rolling update of an
// organisation machine's agent. A second `nfltr up` of the same machine
// (a new pod: same certificate, same agent) takes the agent over while a
// client's end-to-end encrypted stream runs through the first one, which
// then gets SIGTERM (the old pod's shutdown); the stream keeps moving
// across both, through the old agent's drain. Before: the SIGTERM cut it
// at once (the relay client's wait for a replaced connection's sessions
// ignored the drain), and k8s-sidecar's rollout stalled the stream 30 s
// (its re-attach reached the new pod, which reset it until the detach
// bound) in 2 of 3 runs.
func TestOrgTakeoverKeepsOpenStream(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	web, cli := r.as(t, "web", "web"), r.as(t, "cli", "db")
	stream := serve(t, func(c net.Conn) {
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(c, "tick %05d\n", i); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	cfg := writeFile(t, t.TempDir(), "agent.yaml",
		fmt.Sprintf("agent: web\nservices:\n  stream: { tcp: %d, e2ee: true }\n", stream.port()))
	up := func(name string, extra ...string) *proc {
		p := startProc(t, name, web.nfltr(append([]string{"up", "-c", cfg, "--drain", "2m", "--server", "127.0.0.1:" + strconv.Itoa(r.port), "--http-addr", "https://" + r.httpAddr()}, extra...)...))
		p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "SERVICE") && strings.Contains(out, "web/") })
		return p
	}
	// Again, from new pods, if the machine stalled: a replaced agent's
	// sessions end after 30 s.
	if err := stalltest.Try(t, func() error { return keepsOpenStream(t, up, cli) }); err != nil {
		t.Fatal(err)
	}
}

func keepsOpenStream(t *testing.T, up func(name string, extra ...string) *proc, cli *relay) error {
	//realclock: real-socket smoke: two real nfltr processes hand an agent over
	t.Helper()
	old := up("agent web (old pod)")
	defer old.kill()

	in, w, err := os.Pipe()
	if err != nil {
		return err
	}
	t.Cleanup(func() { _ = w.Close() })
	cmd := cli.dial("web/stream")
	cmd.Stdin = in // held open: the stream ends only from the agent's side
	held := startProc(t, "dial cli", cmd)
	_ = in.Close()
	ticks := func() int { return strings.Count(held.output(), "tick ") }
	waitUntil(t, 30*time.Second, func() bool { return ticks() > 40 }) // 2 s in: past a move to a direct path

	// The stream keeps moving: no gap between ticks over 3 s while watched.
	const gapBound = 3 * time.Second
	clock := stalltest.Start(t)
	last, lastAt, worst := ticks(), clock.Ran(), time.Duration(0)
	watch := func(what string, d time.Duration) error {
		for end := stalltest.NewDeadline(d); !end.Passed(); time.Sleep(20 * time.Millisecond) {
			if n := ticks(); n != last {
				last, lastAt = n, clock.Ran()
			}
			worst = max(worst, clock.Ran()-lastAt)
			if worst > gapBound || ended(held) {
				return fmt.Errorf("%s: the open stream stalled %s or ended (bound %s)\n%s", what, worst.Round(10*time.Millisecond), gapBound, tail(held.output(), 20))
			}
		}
		return nil
	}
	// Both pods on this host share the config: the new one takes the
	// agent over with --replace (a second is refused otherwise:
	// agenthold); pods on two hosts have a lock each.
	defer up("agent web (new pod)", "--replace").kill()
	if err := watch("the takeover", 5*time.Second); err != nil {
		return err
	}
	if err := old.cmd.Process.Signal(syscall.SIGTERM); err != nil { // the old pod stops
		return err
	}
	if err := watch("the old agent's drain", 8*time.Second); err != nil {
		return err
	}
	t.Logf("longest gap across the takeover and the old agent's drain: %s", worst.Round(10*time.Millisecond))
	return nil
}

// ended reports whether p has exited.
func ended(p *proc) bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}
