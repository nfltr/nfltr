// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conformance

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCpManyFiles: `nfltr cp a b [c] web/inbox` from another machine to an
// e2ee serve --recv lands every file byte for byte and exits 0 (before:
// 2+ files exited 6 with "every session ended before the service's
// answer: %!w(<nil>)").
func TestCpManyFiles(t *testing.T) {
	r := startNF1Relay(t)
	web, cli := r.as(t, "web", "web"), r.as(t, "cli", "db")
	grpc := "127.0.0.1:" + fmt.Sprint(r.port)
	inbox := t.TempDir()
	cmd := web.nfltr("serve", "inbox", "--agent", "inbox", "--e2ee", "--server", grpc, "--recv", inbox)
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr())
	p := startProc(t, "serve inbox", cmd)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "inbox/inbox") })

	src := t.TempDir()
	for _, n := range []int{2, 3} {
		for _, direct := range []string{"off", "on"} {
			var files []string
			for i := range n {
				size := 10_000 * (i + 1)
				files = append(files, randomFile(t, src, fmt.Sprintf("n%d-%s-%d.bin", n, direct, i), size))
			}
			args := append(append([]string{"cp", "--server", r.httpAddr(), "--direct=" + direct}, files...), "web/inbox")
			cp, code := finished(t, 2*time.Minute, func() *proc { return startProc(t, "cp", cli.nfltr(args...)) })
			if code != 0 {
				t.Fatalf("cp of %d files --direct=%s: exit %d\n%s", n, direct, code, tail(cp.output(), 20))
			}
			for _, f := range files {
				if a, b := sha256File(t, f), sha256File(t, filepath.Join(inbox, filepath.Base(f))); a != b {
					t.Fatalf("%s landed with sha256 %s, not %s", f, b, a)
				}
			}
			checkCpPaths(t, direct, cp.output())
		}
	}
}

// checkCpPaths: every session of a cp says its path, as connect's do
// (cpPathErrors).
func checkCpPaths(t *testing.T, direct, out string) {
	t.Helper()
	for _, e := range cpPathErrors(direct, out) {
		t.Errorf("cp --direct=%s: %s", direct, e)
	}
}

// cpPathErrors is what is wrong with the paths a cp's events say. A
// session opens relayed, and --direct=off never moves it direct (a small
// cp with --direct=on may land before its punch: TestCpPathDirect). With
// --direct=on, a session opened once the pair is direct moves at once, and
// its open may already say so. Its path event waits for the agent's proof
// on the new path, so it comes before or after the open, or never when the
// cp is done first: such an open needs its own path event, or an earlier
// one of another session of the cp onto the same path.
func cpPathErrors(direct, out string) (errs []string) {
	events := parseEvents(out, "")
	own := map[[2]string]bool{} // a session's id and the path it moved to
	opens := 0
	for _, e := range events {
		switch {
		case e.Event == "open":
			opens++
		case e.Event == "path" && e.Path != "relayed":
			own[[2]string{e.Session, e.Path}] = true
			if direct == "off" {
				errs = append(errs, fmt.Sprintf("went direct: %+v", e))
			}
		}
	}
	if opens == 0 {
		return append(errs, "no open event\n"+tail(out, 20))
	}
	seen := map[string]bool{} // the paths a session moved to so far
	for _, e := range events {
		switch {
		case e.Event == "path":
			seen[e.Path] = true
		case e.Event == "open" && e.Path != "relayed":
			if direct != "on" || e.Path == "" || !own[[2]string{e.Session, e.Path}] && !seen[e.Path] {
				errs = append(errs, fmt.Sprintf("open %s path %q, want relayed", e.Session, e.Path))
			}
		}
	}
	return errs
}

// TestCpPathErrors: which direct opens cpPathErrors accepts.
func TestCpPathErrors(t *testing.T) {
	t.Parallel()
	const (
		openA   = `{"event":"open","session":"s-a","path":"relayed"}` + "\n"
		moveA   = `{"event":"path","session":"s-a","path":"direct"}` + "\n"
		directB = `{"event":"open","session":"s-b","path":"direct"}` + "\n"
		moveB   = `{"event":"path","session":"s-b","path":"direct"}` + "\n"
	)
	for _, c := range []struct {
		name, direct, out string
		ok                bool
	}{
		{"relayed", "off", openA, true},
		{"its event after the open", "on", openA + directB + moveB, true},
		{"its event before the open", "on", openA + moveB + directB, true},
		{"no event, another session moved before", "on", openA + moveA + directB, true},
		{"no event, another session moved after", "on", openA + directB + moveA, false},
		{"no event at all", "on", openA + directB, false},
		{"another path than the one moved to", "on", openA + `{"event":"path","session":"s-a","path":"punched"}` + "\n" + directB, false},
		{"no path said", "on", openA + moveA + `{"event":"open","session":"s-b"}` + "\n", false},
		{"direct with --direct=off", "off", openA + moveA + directB, false},
		{"no open", "on", moveA, false},
	} {
		if errs := cpPathErrors(c.direct, c.out); (len(errs) == 0) != c.ok {
			t.Errorf("%s: errors %q, want none: %v", c.name, errs, c.ok)
		}
	}
}

// TestCpPathDirect: a cp long enough for its punch says its session
// moved direct (a path event, as connect's), and lands byte for byte.
func TestCpPathDirect(t *testing.T) {
	r := startNF1Relay(t)
	web, cli := r.as(t, "web", "web"), r.as(t, "cli", "db")
	inbox := t.TempDir()
	cmd := web.nfltr("serve", "inbox", "--agent", "inbox", "--e2ee", "--server", "127.0.0.1:"+fmt.Sprint(r.port), "--recv", inbox)
	cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr())
	p := startProc(t, "serve inbox", cmd)
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, "inbox/inbox") })
	// 512 MiB (sparse: no memory, little disk on the sending side) keeps
	// the transfer running past the punch on loopback.
	f := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(f, 512<<20); err != nil {
		t.Fatal(err)
	}
	cp := startProc(t, "cp", cli.nfltr("cp", "--server", r.httpAddr(), "--direct=on", f, "web/inbox"))
	if code := cp.exitCode(t, 3*time.Minute); code != 0 {
		t.Fatalf("cp: exit %d\n%s", code, tail(cp.output(), 20))
	}
	if a, b := sha256File(t, f), sha256File(t, filepath.Join(inbox, "big.bin")); a != b {
		t.Fatalf("landed with sha256 %s, not %s", b, a)
	}
	checkCpPaths(t, "on", cp.output())
	for _, l := range strings.Split(cp.output(), "\n") {
		if strings.Contains(l, `"event":"open"`) || strings.Contains(l, `"event":"path"`) {
			t.Logf("cp --direct=on: %s", l)
		}
	}
	for _, e := range cp.events("path") {
		if e.Path == "direct" || e.Path == "punched" {
			return
		}
	}
	t.Errorf("cp --direct=on: no path event moved a session direct\n%s", tail(cp.output(), 20))
}

func sha256File(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		return "missing: " + err.Error()
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
