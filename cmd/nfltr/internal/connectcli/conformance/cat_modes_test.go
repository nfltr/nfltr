// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestCatExecAndCp is the contract through real processes
// web serves
// clip with --exec and inbox with --recv to group db. cli (db) gets the
// command's stdout and its status as exit 11 remote_failed with
// exit_status; cp lands a file, and the same name again is refused
// whole (exit 4); eve (ci) is refused before any byte (exit 10).
func TestCatExecAndCp(t *testing.T) {
	t.Parallel() // its own relay, agents and ports
	r := startRelay(t)
	web, cli, eve := r.as(t, "web", "web"), r.as(t, "cli", "db"), r.as(t, "eve", "ci")
	grpc := "127.0.0.1:" + strconv.Itoa(r.port)
	inbox := t.TempDir()
	// One agent per serve process: two processes under one agent name
	// would take it over from each other.
	serve := func(name string, args ...string) {
		cmd := web.nfltr(append([]string{"serve", name, "--agent", name, "--e2ee", "--server", grpc}, args...)...)
		cmd.Env = append(cmd.Env, "HTTP_SERVER_ADDR=https://"+r.httpAddr()) // the relay's one port, as nfltr up's --http-addr
		startProc(t, "serve "+name, cmd).waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, name+"/"+name) })
	}
	serve("clip", "--exec", "--", "sh", "-c", "cat; exit 3")
	serve("inbox", "--recv", inbox)

	var out bytes.Buffer
	p, code := finished(t, 30*time.Second, func() *proc {
		cmd := cli.dial("web/clip")
		cmd.Stdin = strings.NewReader("hi\n")
		out.Reset()
		cmd.Stdout = &out
		return startProc(t, "pipe clip", cmd)
	})
	if code != 11 || out.String() != "hi\n" {
		t.Fatalf("pipe to --exec: exit %d, stdout %q, want 11 and the command's stdout\n%s", code, out.String(), p.output())
	}
	if errs := p.events("error"); len(errs) != 1 || errs[0].Code != "remote_failed" || errs[0].ExitStatus == nil || *errs[0].ExitStatus != 3 {
		t.Fatalf("pipe to --exec: error events %+v, want remote_failed with exit_status 3", errs)
	}

	src := writeFile(t, t.TempDir(), "report.txt", "Q3 numbers: 42")
	cp := func(m *relay) *proc {
		p, _ := finished(t, 60*time.Second, func() *proc {
			return startProc(t, "cp", m.nfltr("cp", "--server", r.httpAddr(), src, "web/inbox"))
		})
		return p
	}
	if p := cp(cli); p.exitCode(t, 60*time.Second) != 0 {
		t.Fatalf("cp: exit %d\n%s", p.exitCode(t, time.Second), p.output())
	}
	if b, err := os.ReadFile(filepath.Join(inbox, "report.txt")); err != nil || string(b) != "Q3 numbers: 42" {
		t.Fatalf("received %q, %v", b, err)
	}
	if p := cp(cli); p.exitCode(t, 60*time.Second) != 4 || len(p.events("error")) != 1 || p.events("error")[0].Code != "refused" {
		t.Errorf("cp of an existing name: want exit 4 refused\n%s", p.output())
	}
	if p := cp(eve); p.exitCode(t, 60*time.Second) != 10 {
		t.Errorf("cp from group ci: exit %d, want 10\n%s", p.exitCode(t, time.Second), p.output())
	}

	// A cp stopped before the service's answer delivered nothing and says
	// so: exit 6, not 0 (F2). SIGTERM at its open event,
	// long before 256 MiB can have landed.
	big := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(big, nil, 0o600); err != nil || os.Truncate(big, 256<<20) != nil {
		t.Fatal(err)
	}
	p = startProc(t, "cp stopped", cli.nfltr("cp", "--server", r.httpAddr(), big, "web/inbox"))
	p.waitFor(t, 30*time.Second, func(out string) bool { return strings.Contains(out, `"event":"open"`) })
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	if code := p.exitCode(t, 60*time.Second); code != 6 || len(p.events("error")) != 1 || p.events("error")[0].Code != "reset" {
		t.Errorf("cp stopped before the answer: exit %d, want 6 reset\n%s", code, p.output())
	}
	if _, err := os.Stat(filepath.Join(inbox, "big.bin")); !os.IsNotExist(err) {
		t.Errorf("a stopped cp's file landed: %v", err)
	}
}
