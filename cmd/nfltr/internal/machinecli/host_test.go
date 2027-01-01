// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecli

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

// A config copied to another machine is said to be a copy, with its fix,
// by status and once by every command presenting the certificate
// (spec/identity CopyIsNoticed, it worked silently).
func TestCopiedConfigIsNoticed(t *testing.T) {
	_, srv := newTestRelay(t, 24*time.Hour)
	defer srv.Close()
	getenv := setup(t, srv)
	prior := machineID
	t.Cleanup(func() { machineID = prior })
	machineID = func() string { return "host-a" }
	var out bytes.Buffer
	if code := run([]string{"enrol", "--code", "enr_good"}, getenv, strings.NewReader(""), &out, &out); code != 0 {
		t.Fatalf("enrol: %d %s", code, out.String())
	}
	copyProblem := func() *Problem {
		_, ps := Check("relay.example:443")
		for _, p := range ps {
			if strings.Contains(p.Problem, "copied") {
				return &p
			}
		}
		return nil
	}
	if p := copyProblem(); p != nil {
		t.Fatalf("on the machine it was enrolled on: %+v", p)
	}
	var w bytes.Buffer
	noticeCopy(&w)
	if w.Len() != 0 {
		t.Fatalf("on the machine it was enrolled on, a command said %q", w.String())
	}

	machineID = func() string { return "host-b" } // the config dir, copied to host b
	p := copyProblem()
	if p == nil || !strings.Contains(p.Fix, "--replace") {
		t.Fatalf("on a copy: %+v, want the copy named with --replace", p)
	}
	noticeCopy(&w)
	if !strings.Contains(w.String(), "copied from another machine") || !strings.Contains(w.String(), "--replace") || strings.Count(w.String(), "\n") != 1 {
		t.Fatalf("on a copy, a command said %q, want one line naming --replace", w.String())
	}

	machineID = func() string { return "" } // copied onto a host with no id (a container)
	if p := copyProblem(); p == nil {
		t.Fatal("copied onto a host with no id: not noticed")
	}
	machineID = func() string { return "host-b" }
	if err := os.Remove(hostPath()); err != nil { // a pair enrolled before the check
		t.Fatal(err)
	}
	if p := copyProblem(); p != nil {
		t.Fatalf("no saved host id: %+v", p)
	}
	// An empty file (a crash after it was created, before its bytes were
	// on disk) is no saved id, not a copy: no warning that sends the user
	// to --replace.
	if err := os.WriteFile(hostPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if p := copyProblem(); p != nil {
		t.Fatalf("an empty host file: %+v", p)
	}
}
