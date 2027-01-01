// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestAgentDrain: nfltr up drains its published services at SIGTERM. The
// agent leaves the relay at once (a new open finds it offline), the
// session already open through it runs to its end within --drain, and the
// process exits once its sessions ended, not at the drain's end.
//
// Every wait is for its event, bounded only against a hang (fixed
// waits failed on a starved Mac): the stream's rest goes out only once the
// agent has left the relay, so it flows through the drain, and the drain is
// longer than every bound, so an agent that waited for its end fails.
func TestAgentDrain(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	// Again, from a new agent, if the machine stalled: the relay closes the
	// link of an agent that left after 30 s.
	n := 0
	if err := stalltest.Try(t, func() error { n++; return agentDrains(t, r, "home"+strings.Repeat("-again", n-1)) }); err != nil {
		t.Fatal(err)
	}
}

func agentDrains(t *testing.T, r *relay, name string) error {
	t.Helper()
	const (
		ticks = 30
		drain = 2 * time.Minute // longer than any wait below
		bound = 30 * time.Second
	)
	finish := make(chan struct{})
	stream := serve(t, func(c net.Conn) {
		for i := range ticks {
			if i == 1 { // the rest once the agent is draining
				select {
				case <-finish:
				case <-time.After(drain): //realclock: real-socket smoke: a drain of the real command, bounded
				}
			}
			if _, err := fmt.Fprintf(c, "tick %02d\n", i); err != nil {
				return
			}
		}
	})
	cfg := writeFile(t, t.TempDir(), "agent.yaml", fmt.Sprintf("agent: %s\nservices:\n  stream: { tcp: %d }\n", name, stream.port()))
	agent := startProc(t, "agent "+name, r.named(t, name).nfltr("up", "-c", cfg, "--drain", drain.String(), "--server", "127.0.0.1:"+fmt.Sprint(r.port), "--http-addr", "https://"+r.httpAddr()))
	agent.waitFor(t, bound, func(out string) bool { return strings.Contains(out, name+"/stream") })

	cmd := r.dial(name + "/stream")
	pr, pw := io.Pipe()
	cmd.Stdin = pr // held open: the stream ends from the agent's side
	var out bytes.Buffer
	cmd.Stdout = &out
	dial := startProc(t, "dial", cmd)
	defer pw.Close() //nolint:errcheck
	waitUntil(t, bound, func() bool { return len(dial.events("open")) == 1 })

	stop, before := time.Now(), len(r.proc.output())
	if err := agent.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	// The relay sees the agent leave (its stream ends) well before the drain.
	r.proc.waitFor(t, bound, func(out string) bool { return strings.Contains(out[before:], `"msg":"agent disconnected`) })
	// The open timeout only bounds the dial's own way to the relay (a
	// starved machine took over 1 s); an offline agent is held for all of it.
	_, held := r.dialRun(t, "x", 3, "not_found", name+"/stream", "--open-timeout", "10s")
	if errs := held.events("error"); errs[0].Reason != "ERROR_REASON_AGENT_OFFLINE" {
		return fmt.Errorf("a new open during the drain: %+v, want the agent gone from the relay (offline)", errs[0])
	}
	close(finish)
	_ = pw.Close()
	if code := dial.exitCode(t, bound); code != 0 || strings.Count(out.String(), "tick") != ticks {
		return fmt.Errorf("dial exit %d, %d of %d ticks: want the open session to run to its end through the drain\n%s", code, strings.Count(out.String(), "tick"), ticks, dial.output())
	}
	if code := agent.exitCode(t, bound); code != 0 {
		return fmt.Errorf("agent exit %d after SIGTERM", code)
	}
	t.Logf("session kept %d ticks across SIGTERM; agent exited %s after it (drain %s)", ticks, time.Since(stop).Round(10*time.Millisecond), drain)
	return nil
}
