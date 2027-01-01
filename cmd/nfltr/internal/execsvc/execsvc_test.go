// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package execsvc

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catproto"
	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }

// serve serves s on a loopback listener (the agent's session queue is a
// net.Listener whose sessions come only through an agent; a TCP
// listener stands in: a client's RST reads as a cut, as link.ErrReset
// does on a queued session, and its half close as io.EOF) and returns
// the address and the listener.
func serve(t *testing.T, s Service) (string, net.Listener) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = s.Serve(ln) }()
	return ln.Addr().String(), ln
}

func dial(t *testing.T, addr string) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	return c.(*net.TCPConn)
}

// run is one session to its status: stdin then a half close.
func run(t *testing.T, s Service, stdin string) (string, *catproto.Exit) {
	t.Helper()
	addr, _ := serve(t, s)
	c := dial(t, addr)
	_, _ = io.WriteString(c, stdin)
	_ = c.CloseWrite()
	var out bytes.Buffer
	d := &catproto.Decoder{Out: &out}
	if _, err := io.Copy(d, c); err != nil {
		t.Fatal(err)
	}
	if !d.Exec() {
		t.Fatal("no exec hello")
	}
	return out.String(), d.Exit()
}

// exitOf reads c, a session, to its status.
func exitOf(t *testing.T, c net.Conn) catproto.Exit {
	t.Helper()
	d := &catproto.Decoder{Out: io.Discard}
	if _, err := io.Copy(d, c); err != nil {
		t.Fatal(err)
	}
	if d.Exit() == nil {
		t.Fatal("no status")
	}
	return *d.Exit()
}

// lines reads the program's first n stdout lines (each its own frame or
// not) of an open session.
func lines(t *testing.T, c net.Conn, n int) []string {
	t.Helper()
	pr, pw := io.Pipe()
	d := &catproto.Decoder{Out: pw}
	go func() { _, _ = io.Copy(d, c); _ = pw.Close() }()
	sc := bufio.NewScanner(pr)
	var got []string
	for len(got) < n && sc.Scan() {
		got = append(got, sc.Text())
	}
	if len(got) < n {
		t.Fatalf("program lines: %q, want %d", got, n)
	}
	return got
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

// gone waits for each pid to be gone (a zombie the test's process does
// not own is reaped by init).
func gone(t *testing.T, within time.Duration, pids ...int) {
	t.Helper()
	deadline := stalltest.NewDeadline(within)
	for _, p := range pids {
		for alive(p) {
			if deadline.Passed() {
				t.Fatalf("pid %d still running %v after the end", p, within)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func pids(t *testing.T, ls []string) []int {
	t.Helper()
	var out []int
	for _, l := range ls {
		p, err := strconv.Atoi(strings.TrimSpace(l))
		if err != nil {
			t.Fatalf("pid line %q", l)
		}
		out = append(out, p)
	}
	return out
}

// holder prints its own pid and a background child's, then waits: a
// program that does not end at its stdin's end.
var holder = []string{"sh", "-c", "sleep 300 </dev/null >/dev/null 2>&1 & echo $$; echo $!; wait"}

// L5: the program's stdout arrives before its status; a non-zero exit, a
// session_timeout kill and a program that does not start each end with
// their status.
func TestExecExitStatus(t *testing.T) {
	out, x := run(t, Service{Argv: []string{"sh", "-c", "cat; echo to-the-log >&2; exit 3"}}, "hi\n")
	if out != "hi\n" || x == nil || x.Status != 3 || x.Reason != "exit" {
		t.Fatalf("exit 3: out %q exit %+v", out, x)
	}
	out, x = run(t, Service{Argv: []string{"sh", "-c", "echo started; exec sleep 30"}, Timeout: 300 * time.Millisecond}, "")
	if out != "started\n" || x == nil || x.Status != -1 || x.Reason != "timeout" {
		t.Fatalf("timeout: out %q exit %+v", out, x)
	}
	if _, x = run(t, Service{Argv: []string{filepath.Join(t.TempDir(), "missing")}}, ""); x == nil || x.Reason != "start" {
		t.Fatalf("missing program: exit %+v", x)
	}
	if _, x = run(t, Service{Argv: []string{"sh", "-c", "kill -9 $$"}}, ""); x == nil || x.Reason != "signal" {
		t.Fatalf("crash: exit %+v", x)
	}
	// A program that never reads stdin still reports while the client
	// keeps writing.
	if _, x = run(t, Service{Argv: []string{"true"}}, strings.Repeat("x", 1<<20)); x == nil || x.Status != 0 {
		t.Fatalf("unread stdin: exit %+v", x)
	}
}

// L2, L3: a cut session (the dialler's reset; on a queued session the
// revoke's, the admission's end, the dialler vanishing) kills the
// program's whole process group, its background child included.
func TestExecResetKillsGroup(t *testing.T) {
	addr, _ := serve(t, Service{Argv: holder})
	c := dial(t, addr)
	ps := pids(t, lines(t, c, 2))
	_ = c.SetLinger(0)
	_ = c.Close() // RST
	gone(t, 10*time.Second, ps...)
}

// L2 after L6: a session cut after its dialler's half
// close (a revoke: the queue conn's reads turn from io.EOF to the reset)
// still kills the group, within a second.
func TestExecHalfCloseThenCutKillsGroup(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	h := &halfClosed{Conn: a}
	go Service{Argv: holder}.session(h, make(chan struct{}), new(atomic.Bool), func() {})
	ps := pids(t, lines(t, b, 2))
	time.Sleep(300 * time.Millisecond) // past the half close
	for _, p := range ps {
		if !alive(p) {
			t.Fatalf("pid %d ended at the half close", p)
		}
	}
	h.cut.Store(true)
	gone(t, time.Second, ps...)
}

// halfClosed is a queued session past its dialler's half close, as
// agent.QueueConn is: its reads return io.EOF until the cut, then the
// cut's error; its writes go to the pipe.
type halfClosed struct {
	net.Conn
	cut atomic.Bool
}

func (h *halfClosed) Read([]byte) (int, error) {
	if h.cut.Load() {
		return 0, errors.New("session reset")
	}
	return 0, io.EOF
}

// L3 after L6: the dialler vanishing past its half close
// (a TCP RST stands in) kills the group: Linux reads io.EOF on after the
// RST, so the keepalive's write finds it, within a second more.
func TestExecHalfCloseThenResetKillsGroup(t *testing.T) {
	addr, _ := serve(t, Service{Argv: holder})
	c := dial(t, addr)
	ps := pids(t, lines(t, c, 2))
	_ = c.CloseWrite()
	time.Sleep(300 * time.Millisecond) // the service reads the half close
	_ = c.SetLinger(0)
	_ = c.Close() // RST
	gone(t, keepalive+2*time.Second, ps...)
}

// L5: the program's exit ends the session; a child it left behind is
// killed.
func TestExecExitKillsLeftChildren(t *testing.T) {
	out, x := run(t, Service{Argv: []string{"sh", "-c", "sleep 300 </dev/null >/dev/null 2>&1 & echo $!"}}, "")
	if x == nil || x.Status != 0 {
		t.Fatalf("exit %+v", x)
	}
	gone(t, 10*time.Second, pids(t, strings.Fields(out))...)
}

// L6: the dialler's half close is the program's stdin end, not the
// session's: the program runs on and its later output and status arrive.
func TestExecHalfCloseIsNotAnEnd(t *testing.T) {
	out, x := run(t, Service{Argv: []string{"sh", "-c", "cat >/dev/null; sleep 0.5; echo after"}}, "in\n")
	if out != "after\n" || x == nil || x.Status != 0 {
		t.Fatalf("out %q exit %+v", out, x)
	}
}

// L6 with the keepalive: past the half close the service
// pings every second; the output and status arrive unchanged.
func TestExecHalfCloseKeepalive(t *testing.T) {
	out, x := run(t, Service{Argv: []string{"sh", "-c", "cat >/dev/null; sleep 2.5; echo after"}}, "in\n")
	if out != "after\n" || x == nil || x.Status != 0 {
		t.Fatalf("out %q exit %+v", out, x)
	}
}

// L4: the agent's stop (its session queue closed) kills every running
// program's group.
func TestExecAgentStopKillsGroups(t *testing.T) {
	addr, ln := serve(t, Service{Argv: holder, Max: 2})
	var all []int
	for range 2 {
		all = append(all, pids(t, lines(t, dial(t, addr), 2))...)
	}
	_ = ln.Close()
	gone(t, 10*time.Second, all...)
}

// L8: beyond Max the program does not start; the session ends with
// status -1, reason max_sessions (not an empty clean end).
func TestExecMaxSessions(t *testing.T) {
	mark := filepath.Join(t.TempDir(), "starts")
	addr, _ := serve(t, Service{Argv: []string{"sh", "-c", "echo x >>" + mark + "; echo up; exec cat"}, Max: 1})
	c1 := dial(t, addr)
	lines(t, c1, 1)
	c2 := dial(t, addr)
	_ = c2.CloseWrite()
	var out bytes.Buffer
	d := &catproto.Decoder{Out: &out}
	if _, err := io.Copy(d, c2); err != nil || out.Len() != 0 {
		t.Fatalf("second session: %q, %v", out.String(), err)
	}
	if x := d.Exit(); x == nil || x.Status != -1 || x.Reason != "max_sessions" {
		t.Fatalf("second session's exit %+v, want -1 max_sessions", x)
	}
	if b, _ := os.ReadFile(mark); string(b) != "x\n" {
		t.Fatalf("starts %q, want one", b)
	}
}

// L7: a reader that does not read blocks the program's writes (bounded
// buffers: the pipe and the session's window), and nothing is lost. The
// program writes 8 MiB in 256 KiB chunks, marking each; the test waits
// for the writer to stall (no new mark for a second since the last one,
// so a writer slowed by load gets more time, not less), then checks it
// stalled short of 8 MiB. Loopback holds about 2.6 MiB unread on a
// stock Linux 6.12 and 0.8 MiB on macOS, well under the bound.
func TestExecSlowReaderBlocks(t *testing.T) {
	dir := t.TempDir()
	done := filepath.Join(dir, "done")
	const chunk, chunks = 256 << 10, 32
	const n = chunk * chunks
	prog := "i=0; while [ $i -lt " + strconv.Itoa(chunks) + " ]; do head -c " + strconv.Itoa(chunk) +
		" /dev/zero || exit 1; i=$((i+1)); : >" + dir + "/w$i; done && touch " + done
	addr, _ := serve(t, Service{Argv: []string{"sh", "-c", prog}})
	c := dial(t, addr)
	marks := func() int {
		m, _ := filepath.Glob(filepath.Join(dir, "w*"))
		return len(m)
	}
	clock := stalltest.Start(t) // a writer that did not run is not a blocked one
	last, at := -1, clock.Ran()
	for {
		if _, err := os.Stat(done); err == nil {
			t.Fatal("the program wrote 8 MiB to a reader that read nothing: unbounded buffer")
		}
		if w := marks(); w != last {
			last, at = w, clock.Ran()
		} else if w > 0 && clock.Ran()-at > time.Second {
			break // the writer is blocked
		}
		if clock.Ran() > 25*time.Second {
			t.Fatalf("the writer neither stalled nor finished: %d of %d chunks", last, chunks)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if last >= chunks {
		t.Fatalf("the writer wrote all %d chunks to a reader that read nothing: unbounded buffer", chunks)
	}
	var cnt countWriter
	d := &catproto.Decoder{Out: &cnt}
	if _, err := io.Copy(d, c); err != nil {
		t.Fatal(err)
	}
	if x := d.Exit(); cnt.n != n || x == nil || x.Status != 0 {
		t.Fatalf("got %d bytes, exit %+v (stalled after %d chunks)", cnt.n, x, last)
	}
}

type countWriter struct{ n int }

func (w *countWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

// The program gets this process's environment without relay keys or
// credentials (serve --exec's help): every NFLTR_ variable goes, any
// case (Windows' names are), and everything else stays, Windows' own
// APPDATA and LOCALAPPDATA too (a program that needs %AppData% broke
// when only 16 names were kept, found on a Windows laptop 2026-12-13).
func TestExecEnvDropsOnlyRelayCredentials(t *testing.T) {
	in := []string{"PATH=/usr/bin", "HOME=/h", "NFLTR_TLS_CERT_FILE=/c", "NFLTR_TLS_KEY_FILE=/k", "NFLTR_API_KEY=k",
		"NFLTR_MACHINE_KEY=m", "Nfltr_Config=/cfg", "NFLTR_AGENT_RELAY_ACCESS=1", "NFLTR_AGENT_NODE=n", "TERM=xterm",
		"APPDATA=C:\\Users\\u\\AppData\\Roaming", "LOCALAPPDATA=C:\\Users\\u\\AppData\\Local", "SystemRoot=C:\\Windows",
		"ComSpec=C:\\Windows\\system32\\cmd.exe", "AWS_PROFILE=p"}
	env := Env(in)
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(strings.ToUpper(k), "NFLTR_") {
			t.Errorf("exec env keeps %s", kv)
		}
	}
	for _, kv := range in {
		if k, _, _ := strings.Cut(kv, "="); !strings.HasPrefix(strings.ToUpper(k), "NFLTR_") && !slices.Contains(env, kv) {
			t.Errorf("exec env lost %s: %q", kv, env)
		}
	}
	// and the program runs with it
	// a random value: a fixed short one ("s3") matched a CI slot path ("vm2s3")
	secret := rand.Text()
	t.Setenv("NFLTR_EXECSVC_TEST_SECRET", secret)
	t.Setenv("EXECSVC_TEST_KEPT", "kept-"+secret)
	out, x := run(t, Service{Argv: []string{"env"}}, "")
	if x == nil || x.Status != 0 || strings.Contains(out, "="+secret) || !strings.Contains(out, "EXECSVC_TEST_KEPT=kept-"+secret) {
		t.Fatalf("program env %q, exit %+v", out, x)
	}
}

const serverHelperEnv = "EXECSVC_SERVER_HELPER"

// TestHelperServes is the serving process TestExecServerKilledKillsGroup
// kills: it serves holder and prints its address.
func TestHelperServes(t *testing.T) {
	if os.Getenv(serverHelperEnv) == "" {
		t.Skip("helper")
	}
	addr, _ := serve(t, Service{Argv: holder})
	_, _ = os.Stdout.WriteString(addr + "\n")
	time.Sleep(time.Hour)
}

// L9: a SIGKILLed server (nothing in it runs) still ends the program's
// whole group within 2 s: the guard leading the group watches it.
func TestExecServerKilledKillsGroup(t *testing.T) {
	if os.Getenv(serverHelperEnv) != "" {
		t.Skip("helper")
	}
	srv := exec.Command(os.Args[0], "-test.run=^TestHelperServes$")
	srv.Env = append(os.Environ(), serverHelperEnv+"=1")
	out, err := srv.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
	addr, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, strings.TrimSpace(addr))
	ps := pids(t, lines(t, c, 2))
	_ = srv.Process.Kill() // SIGKILL
	_ = srv.Wait()
	gone(t, 2*time.Second, ps...)
}

// farGuard is `nfltr exec-guard holder` (this test binary is a guard too).
func farGuard(t *testing.T, prog []string, parent ...string) (*exec.Cmd, []int) {
	t.Helper()
	argv := append([]string{os.Args[0], GuardCommand}, prog...)
	if len(parent) > 0 { // a stand-in for sudo: it runs the guard as a child
		argv = append(parent, argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	if os.Getenv(nsEnv) == "" { // never a dedicated user's sweep (kill(-1)) here
		cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "SUDO_UID=") })
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	sc := bufio.NewScanner(out)
	var ls []string
	for len(ls) < 2 && sc.Scan() {
		ls = append(ls, sc.Text())
	}
	return cmd, pids(t, ls)
}

// The far guard (an exec service as another user: sudo relays the
// session's end to its child, the guard) forwards a SIGTERM to the
// program's whole group, and reports the signal.
func TestFarGuardForwardsTheEnd(t *testing.T) {
	cmd, ps := farGuard(t, holder)
	_ = cmd.Process.Signal(syscall.SIGTERM)
	gone(t, 2*time.Second, ps...)
	if err := cmd.Wait(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() == 0 {
		t.Fatalf("guard after the program's SIGTERM: %v, want a non-zero status", err)
	}
}

// Its parent (sudo) SIGKILLed, the far guard SIGKILLs the program's whole
// group within 2 s: what nfltr up's SIGKILL of the near group, or nfltr up
// killed, comes to on the far side.
func TestFarGuardEndsWithItsParent(t *testing.T) {
	cmd, ps := farGuard(t, holder, "sh", "-c", `"$@"; :`, "sudo")
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	gone(t, 2*time.Second, ps...)
}

// A program that exits (its stdin ended: the client or nfltr up gone,
// before any signal) leaves no child behind the far guard either.
func TestFarGuardExitKillsLeftChildren(t *testing.T) {
	cmd, ps := farGuard(t, []string{"sh", "-c", "sleep 300 </dev/null >/dev/null 2>&1 & echo $$; echo $!"})
	_ = cmd.Wait()
	gone(t, 2*time.Second, ps...)
}
