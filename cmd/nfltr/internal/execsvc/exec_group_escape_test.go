// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package execsvc

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// Security red-team (claim 4, exec-guard): a process group
// is no boundary. A descendant that calls setsid(2) leaves the program's
// group, so neither execsvc's per-session kill (procguard.Terminate of
// -pgid) nor a guard's kill of its group reaches it. Same-user exec keeps
// that as its documented limit (TestSameUserSetsidChildOutlivesSession);
// an exec service run as a dedicated user ends every process of that user
// with the session (the guard's sweep, and nfltr's own after each session).

// escaper is a perl program (perl is on every unix runner) that forks a
// child, has it call setsid(2) and exec sleep, prints the child's pid,
// then runs then (perl): the child has left the program's process group.
func escaper(t *testing.T, then string) []string {
	t.Helper()
	p, err := exec.LookPath("perl")
	if err != nil {
		t.Fatal("need perl for a portable setsid(2)")
	}
	return []string{p, "-e", `$|=1;
use POSIX qw(setsid);
my $pid = fork();
die "fork: $!" unless defined $pid;
if ($pid == 0) {
    setsid();
    open(STDIN,  "<", "/dev/null");
    open(STDOUT, ">", "/dev/null");
    open(STDERR, ">", "/dev/null");
    exec("sleep", "300");
    exit(1);
}
print "$pid\n";
` + then}
}

// killEscaped reaps the escaped process at the test's end whatever the
// outcome, so the test leaves nothing behind.
func killEscaped(t *testing.T, pid int) {
	t.Cleanup(func() {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})
}

// goneReaped is gone for a process that may be this one's child: pid 1
// of the test's namespace inherits the orphans and must reap them.
func goneReaped(t *testing.T, within time.Duration, pid int) {
	t.Helper()
	deadline := stalltest.NewDeadline(within)
	for {
		_, _ = syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
		if !alive(pid) {
			return
		}
		if deadline.Passed() {
			t.Fatalf("pid %d still running %v after the end", pid, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The documented limit of same-user exec: the session's end ends the
// program's process group, and a process that leaves the group outlives
// the session (docs/guides/nfltr-up.md, docs/spec/security.md).
func TestSameUserSetsidChildOutlivesSession(t *testing.T) {
	out, x := run(t, Service{Argv: escaper(t, "")}, "")
	if x == nil || x.Status != 0 {
		t.Fatalf("program exit %+v", x)
	}
	ps := pids(t, strings.Fields(out))
	killEscaped(t, ps[0])
	time.Sleep(500 * time.Millisecond)
	if !alive(ps[0]) {
		t.Fatal("the setsid child ended with a same-user session; update the documented limit")
	}
}

const nsEnv = "EXECSVC_NAMESPACE_TEST"

// inNamespace runs the calling test again as pid 1 of a new user and pid
// namespace (unshare --user --pid --fork) and reports whether this is that
// run. There a dedicated user's kill(-1) reaches only the test's own
// processes (pid 1 itself is spared), SUDO_UID says sudo ran the guard,
// and the guard's lock lives in a temp dir. Outside Linux, or without
// unshare off CI, the test is skipped; on CI it never is.
func inNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv(nsEnv) == t.Name() {
		if os.Getpid() != 1 {
			t.Fatal("not pid 1 of a pid namespace: a sweep here would kill every process of this user")
		}
		t.Setenv("SUDO_UID", "1")
		t.Setenv("TMPDIR", t.TempDir())
		return true
	}
	if runtime.GOOS != "linux" {
		t.Skip("a dedicated user's sweep (kill(-1)) is tested only inside unshare --user --pid (Linux)")
	}
	un, err := exec.LookPath("unshare")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI runs this test: install unshare (util-linux)")
		}
		t.Skip("no unshare (util-linux)")
	}
	cmd := exec.Command(un, "--user", "--pid", "--fork", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), nsEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name())) {
		t.Fatalf("in a user and pid namespace: %v\n%s", err, out)
	}
	return false
}

// dedicated is argv run by a guard as a dedicated user (the far guard;
// env stands in for sudo, which sets SUDO_UID), and its sweep.
func dedicated(argv []string) Service {
	sudo := []string{"env", "SUDO_UID=1", os.Args[0], GuardCommand}
	return Service{Argv: append(slices.Clone(sudo), argv...), Sweep: append(sudo, SweepFlag)}
}

// The first test, on the dedicated-user path: the program exits, so
// the session ends, and its setsid child ends with it.
func TestDedicatedUserSetsidChildEndsWithSession(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	out, x := run(t, dedicated(escaper(t, "")), "")
	if x == nil {
		t.Fatal("no status")
	}
	ps := pids(t, strings.Fields(out))
	killEscaped(t, ps[0])
	goneReaped(t, 5*time.Second, ps[0])
}

// The second test, on the dedicated-user path: a cut (a revoke,
// the dialler gone) ends the setsid grandchild of a program still running.
func TestDedicatedUserSetsidChildEndsWithCut(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	addr, _ := serve(t, dedicated(escaper(t, "sleep 300;")))
	c := dial(t, addr)
	ps := pids(t, lines(t, c, 1))
	killEscaped(t, ps[0])
	_ = c.SetLinger(0)
	_ = c.Close() // RST: the session is cut
	goneReaped(t, 10*time.Second, ps[0])
}

// A program that SIGKILLs its guard first (so no guard sweeps) and leaves
// a setsid child: nfltr's own sweep after the session ends it.
func TestDedicatedUserGuardKilledSweepEndsIt(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	out, _ := run(t, dedicated(escaper(t, "kill 'KILL', getppid();")), "")
	ps := pids(t, strings.Fields(out))
	killEscaped(t, ps[0])
	goneReaped(t, 10*time.Second, ps[0])
}

// One session at a time per dedicated user: a second guard while one
// runs is refused before its program starts.
func TestDedicatedUserSecondGuardRefused(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	sudo := []string{"sh", "-c", `"$@"; :`, "sudo"} // a guard's parent is never pid 1
	first, ps := farGuard(t, holder, sudo...)
	marker := filepath.Join(t.TempDir(), "started")
	second := exec.Command(os.Args[0], GuardCommand, "touch", marker) // refused before it watches its parent
	out, err := second.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 125 || !strings.Contains(string(out), "another session of this user is running") {
		t.Fatalf("second guard: %v %q, want status 125 and the refusal", err, out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the refused guard started its program")
	}
	for _, p := range ps {
		if !alive(p) {
			t.Fatalf("the first session's pid %d ended", p)
		}
	}
	_ = first.Process.Signal(syscall.SIGTERM)
	_ = first.Wait()
}

// A failed sweep (a process of the last session may run on) refuses every
// later session with sweep_failed: fail closed. The sweep here succeeds
// once (at the start), then fails.
func TestSweepFailureRefusesNextSession(t *testing.T) {
	once := filepath.Join(t.TempDir(), "once")
	s := Service{Argv: []string{"true"}, Sweep: []string{"mkdir", once}}
	addr, _ := serve(t, s)
	for i, want := range []string{"exit", "sweep_failed"} {
		c := dial(t, addr)
		_ = c.CloseWrite()
		x := exitOf(t, c)
		if x.Reason != want {
			t.Fatalf("session %d: %+v, want reason %s", i+1, x, want)
		}
	}
}

// A session that arrives while the last one ends (its client killed, the
// sweep after it still running) waits for that end and is served, not
// refused max_sessions: the slot is busy only until the sweep ends
// (smoke-test-demo row 28c, red once on a busy VM). The sweep here passes
// at the start, takes a second after the first session and writes nothing after
// the second, whose sweep may still run when the test's directory goes.
func TestSessionDuringSweepWaits(t *testing.T) {
	d := t.TempDir()
	sweeping := filepath.Join(d, "sweeping")
	sweep := `[ -e "$1/start" ] || { touch "$1/start"; exit 0; }; [ ! -e "$1/swept" ] || exit 0; touch "$1/sweeping"; sleep 1; touch "$1/swept"; rm "$1/sweeping"`
	addr, _ := serve(t, Service{Argv: []string{"sh", "-c", "echo up; exec cat"}, Sweep: []string{"sh", "-c", sweep, "-", d}})
	c1 := dial(t, addr)
	lines(t, c1, 1)
	_ = c1.SetLinger(0)
	_ = c1.Close() // RST: the client killed
	for deadline := stalltest.NewDeadline(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(sweeping); err == nil {
			break
		}
		if deadline.Passed() {
			t.Fatal("the sweep after the cut session did not start")
		}
	}
	c2 := dial(t, addr)
	if got := lines(t, c2, 1); got[0] != "up" {
		t.Fatalf("second session: %q, want up", got)
	}
	if _, err := os.Stat(sweeping); err == nil {
		t.Fatal("the second session started before the sweep ended")
	}
}

func TestDedicatedUserPredicate(t *testing.T) {
	for _, c := range []struct {
		sudoUID string
		uid     int
		want    bool
	}{
		{"", 1001, false},     // no sudo: a developer's own login
		{"1001", 1001, false}, // sudo to oneself
		{"1001", 0, false},    // root
		{"x", 1001, false},
		{"1000", 1001, true},
	} {
		if got := dedicatedUser(c.sudoUID, c.uid); got != c.want {
			t.Errorf("dedicatedUser(%q, %d) = %v, want %v", c.sudoUID, c.uid, got, c.want)
		}
	}
}

func TestSweepArgv(t *testing.T) {
	recipe := []string{"/usr/bin/sudo", "-n", "-u", "nfltr-agent", "--", "/usr/local/bin/nfltr", "exec-guard", "/usr/local/bin/claude"}
	got, err := SweepArgv(recipe)
	want := []string{"/usr/bin/sudo", "-n", "-u", "nfltr-agent", "--", "/usr/local/bin/nfltr", "exec-guard", "--sweep"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("recipe: %q %v, want %q", got, err, want)
	}
	for _, argv := range [][]string{{"claude"}, {"sudo", "-u", "a", "claude"}} {
		if got, err := SweepArgv(argv); got != nil || err != nil {
			t.Fatalf("%q: %q %v, want none", argv, got, err)
		}
	}
	for _, argv := range [][]string{
		{"sudo", "-u", "a", "--", "nfltr", "exec-guard", "claude"},
		{"sudo", "-n", "-u", "a", "--", "nfltr", "exec-guard", "--sweep"},
		{"sudo", "-n", "-u", "a", "--", "nfltr", "exec-guard"},
	} {
		if _, err := SweepArgv(argv); err == nil {
			t.Fatalf("%q: accepted", argv)
		}
	}
}
