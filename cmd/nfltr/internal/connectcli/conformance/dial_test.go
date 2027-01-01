// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/execstub"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestDial covers nfltr pipe's contract against one relay: bytes both ways,
// half close in each direction, events and every exit code that needs no
// fault in the relay itself.
func TestDial(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	upper := serve(t, func(c net.Conn) { // reads to EOF, then answers
		b, _ := io.ReadAll(c)
		_, _ = c.Write([]byte(strings.ToUpper(string(b)) + ":" + strconv.Itoa(len(b))))
	})
	late := make(chan int64, 4)
	banner := serve(t, func(c net.Conn) { // half-closes first, then reads
		_, _ = c.Write([]byte("banner"))
		_ = c.(*net.TCPConn).CloseWrite()
		n, _ := io.Copy(io.Discard, c)
		late <- n
	})
	r.startAgent(t, "home", map[string]int{"upper": upper.port(), "banner": banner.port(), "closed": nfltrtestbin.RefusedPort(t)})
	unreachable := r.runAgent(t, "far", map[string]string{"void": "{ tcp: 9, forward: \"192.0.2.1:9\" }"}, "") // TEST-NET-1: never answers
	unreachable.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "far/void") })

	t.Run("bytes and our half close", func(t *testing.T) {
		var stdout bytes.Buffer
		p, code := finished(t, 30*time.Second, func() *proc {
			cmd := r.dial("home/upper")
			cmd.Stdin = strings.NewReader("hello")
			stdout.Reset()
			cmd.Stdout = &stdout
			return startProc(t, "dial", cmd)
		})
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
		if stdout.String() != "HELLO:5" {
			t.Fatalf("stdout %q, want HELLO:5 (the answer after our EOF)", stdout.String())
		}
		open, closeEv := p.events("open"), p.events("close")
		if len(open) != 1 || open[0].Target != "home/upper" || open[0].E2EE == nil || *open[0].E2EE || !strings.HasPrefix(open[0].Session, "s-") {
			t.Fatalf("open events %+v: want one, target home/upper, e2ee false", open)
		}
		if len(closeEv) != 1 || closeEv[0].Session != open[0].Session || closeEv[0].BytesIn == nil || closeEv[0].BytesOut == nil || *closeEv[0].BytesIn != 7 || *closeEv[0].BytesOut != 5 {
			t.Fatalf("close events %+v: want bytes_in 7, bytes_out 5", closeEv)
		}
		// A relayed session with nothing end to end: never "delivered".
		if closeEv[0].Reason != "closed" || closeEv[0].Message != "sent, not confirmed by the far end" {
			t.Fatalf("close event reason %q message %q: want closed, and sent, not confirmed by the far end", closeEv[0].Reason, closeEv[0].Message)
		}
		if lines := strings.Split(strings.TrimSpace(p.output()), "\n"); len(p.events("")) != len(lines) {
			t.Fatalf("stderr has lines that are not JSON events:\n%s", p.output())
		}
	})

	// The remote's half close closes stdout only: what dial sends after
	// it still arrives, and dial exits once stdin ends too.
	t.Run("remote half close", func(t *testing.T) {
		cmd := r.dial("home/banner")
		stdin, _ := cmd.StdinPipe()
		stdout, _ := cmd.StdoutPipe()
		p := startProc(t, "dial", cmd)
		got, err := io.ReadAll(stdout)
		if err != nil || string(got) != "banner" {
			t.Fatalf("stdout %q %v", got, err)
		}
		select {
		case <-p.done:
			t.Fatalf("dial exited at the remote's half close (exit %d) while stdin was open", p.cmd.ProcessState.ExitCode())
		case <-time.After(300 * time.Millisecond):
		}
		_, _ = stdin.Write([]byte("late bytes"))
		_ = stdin.Close()
		if code := p.exitCode(t, 30*time.Second); code != 0 {
			t.Fatalf("exit %d", code)
		}
		select {
		case n := <-late:
			if n != int64(len("late bytes")) {
				t.Fatalf("the remote read %d bytes after its half close, want %d", n, len("late bytes"))
			}
		case <-stalltest.After(10 * time.Second):
			t.Fatal("the remote never got the bytes sent after its half close")
		}
	})

	// The agent answers the open only once it reached its target: a target
	// that refuses the connection is exit 4, one that never answers exit 5
	// (the agent's dial bound), never an empty session that exits 0.
	t.Run("exit 4 target refused", func(t *testing.T) {
		_, p := r.dialRun(t, "x", 4, "refused", "home/closed")
		if len(p.events("open")) != 0 {
			t.Fatalf("an open event for a refused target:\n%s", p.output())
		}
	})
	t.Run("exit 5 target unreachable", func(t *testing.T) {
		_, p := r.dialRun(t, "x", 5, "unreachable", "far/void", "--open-timeout", "25s")
		if errs := p.events("error"); !strings.Contains(errs[0].Message, "192.0.2.1") {
			t.Fatalf("want the agent's answer naming its target: %+v", errs)
		}
	})

	cases := []struct {
		name string
		args []string
		env  []string
		exit int
		code string
	}{
		{"usage", []string{"home/Bad_Service"}, nil, 1, "usage"},
		{"no target", nil, nil, 1, "usage"},
		{"unknown certificate", []string{"home/upper"}, []string{foreignCert(t)}, 2, "auth"},
		{"no credential", []string{"home/upper"}, []string{noCert(t)}, 2, "auth"},
		{"undeclared service", []string{"home/nosuch"}, nil, 3, "not_found"},
		{"relay unreachable", []string{"home/upper", "--server", "127.0.0.1:" + strconv.Itoa(nfltrtestbin.RefusedPort(t)), "--open-timeout", "3s"}, nil, 5, "unreachable"},
	}
	for _, c := range cases {
		t.Run("exit "+strconv.Itoa(c.exit)+" "+c.name, func(t *testing.T) {
			var clock *stalltest.Clock
			p, code := finished(t, 30*time.Second, func() *proc {
				cmd := r.dial(c.args...)
				cmd.Env = append(cmd.Env, c.env...)
				cmd.Stdin = strings.NewReader("x")
				clock = stalltest.Start(t)
				return startProc(t, "dial", cmd)
			})
			if code != c.exit {
				t.Fatalf("exit %d, want %d", code, c.exit)
			}
			errs := p.events("error")
			if len(errs) != 1 || errs[0].Code != c.code || errs[0].Message == "" {
				t.Fatalf("error events %+v, want one with code %s", errs, c.code)
			}
			if strings.Contains(p.output(), "PRIVATE KEY") {
				t.Fatal("stderr carries a private key")
			}
			if d := clock.Ran(); d > 15*time.Second {
				t.Fatalf("took %s", d)
			}
		})
	}

	t.Run("held while the agent is offline", func(t *testing.T) {
		late := r.named(t, "late") // a machine whose agent is offline
		cmd := r.dial("late/upper", "--open-timeout", "20s")
		cmd.Stdin = strings.NewReader("held")
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		p := startProc(t, "dial", cmd)
		time.Sleep(time.Second)
		late.startAgent(t, "upper", map[string]int{"upper": upper.port()}) // late/upper: late's agent named like the service
		if code := p.exitCode(t, 30*time.Second); code != 0 || stdout.String() != "HELD:4" {
			t.Fatalf("exit %d, stdout %q: want 0 and HELD:4 once the agent connected\n%s", code, stdout.String(), p.output())
		}
		if errs := p.events("error"); len(errs) != 0 {
			t.Fatalf("error events while held: %+v", errs)
		}
	})
	// An agent offline for the whole open timeout: the open is held, then
	// exit 3. The timeout is 10 s, not 2: it also bounds the dial's own way
	// to the relay, which a starved machine took over 2 s for (exit 5,
	// "no answer within the open timeout").
	t.Run("exit 3 agent offline for the whole open timeout", func(t *testing.T) {
		r.named(t, "gone") // a machine, its agent never online
		start := time.Now()
		_, p := r.dialRun(t, "x", 3, "not_found", "gone/db", "--open-timeout", "10s")
		if d := time.Since(start); d < 10*time.Second {
			t.Fatalf("failed after %s: want the open held for the 10 s open timeout", d)
		}
		if errs := p.events("error"); errs[0].Reason != "ERROR_REASON_AGENT_OFFLINE" {
			t.Fatalf("error %+v: want reason ERROR_REASON_AGENT_OFFLINE", errs[0])
		}
	})

	t.Run("exit 8 parent gone", func(t *testing.T) {
		dir := t.TempDir()
		// The parent starts dial with a stdin that stays open (the test's
		// pipe: a background job's stdin is /dev/null unless redirected),
		// records dial's pid, then waits; the test kills it.
		parent := execstub.Write(t, filepath.Join(dir, "parent.sh"), `#!/bin/sh
exec 3<&0
"$NFLTR" pipe --server "$SERVER" --exit-with-parent home/upper <&3 2>"$DIR/events" &
echo $! > "$DIR/pid"
wait
`)
		cmd := exec.Command(parent)
		cmd.Env = r.env("NFLTR="+r.bin, "SERVER="+r.httpAddr(), "DIR="+dir)
		stdin, _ := cmd.StdinPipe()
		defer stdin.Close() //nolint:errcheck
		p := startProc(t, "parent", cmd)
		var pid int
		waitUntil(t, 30*time.Second, func() bool {
			b, _ := os.ReadFile(filepath.Join(dir, "pid"))
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			ev, _ := os.ReadFile(filepath.Join(dir, "events"))
			return pid > 0 && len(parseEvents(string(ev), "open")) == 1
		})
		_ = p.cmd.Process.Signal(syscall.SIGKILL)
		waitUntil(t, 10*time.Second, func() bool { return syscall.Kill(pid, 0) != nil })
		ev, _ := os.ReadFile(filepath.Join(dir, "events"))
		errs := parseEvents(string(ev), "error")
		if len(errs) != 1 || errs[0].Code != "parent_gone" {
			t.Fatalf("events after the parent died:\n%s", ev)
		}
	})
}

// TestDialResetWhenRelayDies: a session whose relay is killed ends with
// exit 6 and an error event with code reset.
func TestDialResetWhenRelayDies(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	svc := serve(t, echo)
	r.startAgent(t, "home", map[string]int{"echo": svc.port()})
	cmd := r.dial("home/echo")
	stdin, _ := cmd.StdinPipe()
	defer stdin.Close() //nolint:errcheck
	stdout, _ := cmd.StdoutPipe()
	p := startProc(t, "dial", cmd)
	_, _ = stdin.Write([]byte("ping"))
	b := make([]byte, 4)
	if _, err := io.ReadFull(stdout, b); err != nil || string(b) != "ping" {
		t.Fatalf("echo %q %v", b, err)
	}
	r.proc.kill()
	if code := p.exitCode(t, 30*time.Second); code != 6 {
		t.Fatalf("exit %d, want 6", code)
	}
	if errs := p.events("error"); len(errs) != 1 || errs[0].Code != "reset" {
		t.Fatalf("error events %+v, want one reset", errs)
	}
}

// TestDialFlowControl: a client that does not read stdout stalls the
// remote writer; the sidecar's memory stays bounded.
func TestDialFlowControl(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	flood := startFlood(t)
	r.startAgent(t, "home", map[string]int{"flood": flood.port()})
	cmd := r.dial("home/flood")
	stdin, _ := cmd.StdinPipe()
	defer stdin.Close()           //nolint:errcheck
	stdout, _ := cmd.StdoutPipe() // never read
	defer stdout.Close()          //nolint:errcheck
	p := startProc(t, "dial", cmd)
	_, _ = stdin.Write([]byte("flw"))
	assertStalls(t, flood.written("flw"), p.cmd.Process.Pid)
}

// flood is a remote that, once a connection sent it a 3-byte tag, writes
// that connection 1 MiB buffers until a write fails. written(tag) counts
// the bytes written to the connections that sent tag, so a stall is
// judged on the one connection under test, not on every connection the
// port accepted (an earlier session's, or a stray dialler's).
type flood struct {
	*service
	mu  sync.Mutex
	per map[string]*atomic.Int64
}

func startFlood(t *testing.T) *flood {
	t.Helper()
	f := &flood{per: map[string]*atomic.Int64{}}
	f.service = serve(t, func(c net.Conn) {
		tag := make([]byte, 3)
		if _, err := io.ReadFull(c, tag); err != nil {
			return
		}
		written := f.written(string(tag))
		buf := make([]byte, 1<<20)
		for {
			n, err := c.Write(buf)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	return f
}

func (f *flood) written(tag string) *atomic.Int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.per[tag] == nil {
		f.per[tag] = new(atomic.Int64)
	}
	return f.per[tag]
}

// assertStalls checks a remote writer to a non-reading client stops
// within bounded buffering (no change for 2 s; the kernel's socket buffers
// grow a little first) and pid's memory stays bounded.
func assertStalls(t *testing.T, written *atomic.Int64, pid int) {
	t.Helper()
	const maxBuffered = 96 << 20
	clock := stalltest.Start(t) // a writer that did not run is not a stalled one
	last, since := written.Load(), clock.Ran()
	for clock.Ran()-since < 2*time.Second {
		time.Sleep(250 * time.Millisecond)
		w := written.Load()
		if w > maxBuffered || clock.Ran() > 30*time.Second {
			t.Fatalf("remote wrote %d bytes to a client that reads nothing: want it stalled below %d", w, maxBuffered)
		}
		if w != last || w == 0 { // a stall counts from the first byte written
			last, since = w, clock.Ran()
		}
	}
	if rss := rssBytes(t, pid); rss > 128<<20 {
		t.Fatalf("sidecar RSS %d bytes with %d bytes pending: want bounded (< 128 MiB)", rss, last)
	}
	t.Logf("stalled after %d bytes; sidecar RSS %d KiB", last, rssBytes(t, pid)>>10)
}

func rssBytes(t *testing.T, pid int) int64 {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		t.Fatalf("ps: %v", err)
	}
	kb, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return kb << 10
}

func waitUntil(t *testing.T, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := stalltest.NewDeadline(d)
	for !ok() {
		if deadline.Passed() {
			t.Fatalf("condition not met within %s", d)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
