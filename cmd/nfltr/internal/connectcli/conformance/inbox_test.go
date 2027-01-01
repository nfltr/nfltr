// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conformance

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestInboxOnOff: a machine's inbox is off until nfltr inbox on: a cp to
// it is refused naming the command the receiver runs; on, it installs the
// machine's service (the fake's), and of it and the nfltr up already
// running one serves <machine>/inbox, the other leaves it (no restart), the file lands in the
// directory and nfltr inbox lists it (sender, name, done); off again, cp
// is refused again and what arrived stays.
func TestInboxOnOff(t *testing.T) {
	r := startNF1Relay(t)
	web, cli := r.as(t, "web", "web"), r.as(t, "cli", "db")
	grpc := "127.0.0.1:" + fmt.Sprint(r.port)
	// nfltr inbox on installs the machine's service: the fake service
	// manager's (journey's), in a home of its own, stopped at the end.
	fake, home := t.TempDir(), t.TempDir()
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"launchctl", "systemctl", "loginctl"} {
		if err := os.Symlink(filepath.Join(root, "scripts", "lib", "fake-service-manager.sh"), filepath.Join(fake, b)); err != nil {
			t.Fatal(err)
		}
	}
	path := "PATH=" + fake + string(os.PathListSeparator) + filepath.Dir(r.bin) + string(os.PathListSeparator) + os.Getenv("PATH")
	run := func(m *relay, args ...string) *exec.Cmd {
		c := m.nfltr(args...)
		c.Env = append(c.Env, "NFLTR_TEST_FAKE_ENCLAVE=1", "HTTP_SERVER_ADDR=https://"+r.httpAddr(), "HOME="+home, path)
		return c
	}
	for _, e := range run(web).Env {
		if v, ok := strings.CutPrefix(e, "NFLTR_CONFIG="); ok {
			pidf := filepath.Join(filepath.Dir(v), "fake-daemon.pid")
			t.Cleanup(func() {
				if b, err := os.ReadFile(pidf); err == nil { // #nosec G304 -- the test's own file
					if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
						if p, err := os.FindProcess(pid); err == nil {
							_ = p.Kill()
						}
					}
				}
			})
		}
	}
	out := func(m *relay, args ...string) string {
		t.Helper()
		b, err := run(m, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("nfltr %v: %v\n%s", args, err, b)
		}
		return string(b)
	}
	up := startProc(t, "up", run(web, "up", "-c", writeFile(t, t.TempDir(), "daemon.yaml", "# nothing\n"), "--server", grpc))
	up.waitFor(t, 30*time.Second, func(o string) bool { return strings.Contains(o, "nothing to publish") })
	src := t.TempDir()
	file := randomFile(t, src, "report.bin", 300_000)
	cp := func(name string) (int, string) {
		p := startProc(t, name, run(cli, "cp", "--open-timeout=5s", "--server", r.httpAddr(), file, "web/inbox")) // several tries in each wait below
		return p.exitCode(t, 2*time.Minute), p.output()
	}
	refused := func(when string) {
		t.Helper()
		var code int
		var o string
		for deadline := stalltest.NewDeadline(20 * time.Second); !deadline.Passed(); time.Sleep(time.Second) {
			if code, o = cp("cp " + when); code != 0 && strings.Contains(o, "nfltr inbox on") {
				return
			}
		}
		t.Fatalf("cp %s: exit %d, want a refusal naming nfltr inbox on\n%s", when, code, tail(o, 10))
	}
	refused("before on")

	dir := filepath.Join(t.TempDir(), "in")
	if o := out(web, "inbox", "on", "--dir", dir); !strings.Contains(o, "web/inbox") {
		t.Fatalf("inbox on: %s", o)
	}
	var code int
	var o string
	for deadline := stalltest.NewDeadline(30 * time.Second); !deadline.Passed(); time.Sleep(time.Second) {
		if code, o = cp("cp on"); code == 0 {
			break
		}
	}
	if code != 0 {
		t.Fatalf("cp after inbox on: exit %d\n%s\nup:\n%s", code, tail(o, 10), tail(up.output(), 20))
	}
	if sha256File(t, file) != sha256File(t, filepath.Join(dir, "report.bin")) {
		t.Fatal("report.bin did not land whole")
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("inbox dir %v %v, want 0700", fi, err)
	}
	// The receiver logs the receive's end after it answered the commit cp
	// exits on: wait for the entry.
	list := out(web, "inbox")
	for deadline := stalltest.NewDeadline(10 * time.Second); !(strings.Contains(list, "report.bin") && strings.Contains(list, "done")) && !deadline.Passed(); time.Sleep(100 * time.Millisecond) {
		list = out(web, "inbox")
	}
	// The sender as the relay names the caller: its machine name, else
	// its machine id (this relay sends no name), never unknown.
	if strings.Contains(list, "unknown") || !strings.Contains(list, "report.bin") || !strings.Contains(list, "done") {
		t.Fatalf("nfltr inbox:\n%s", list)
	}
	t.Logf("nfltr inbox:\n%s", list)

	if o := out(web, "inbox", "off"); !strings.Contains(o, dir) {
		t.Fatalf("inbox off: %s", o)
	}
	refused("after off")
	if _, err := os.Stat(filepath.Join(dir, "report.bin")); err != nil {
		t.Fatalf("off removed what arrived: %v", err)
	}
}
