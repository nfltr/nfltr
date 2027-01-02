// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package execstub

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The warm-up run must not execute the body; a real run must.
func TestWriteWarmsWithoutRunningTheBody(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	stub := Write(t, filepath.Join(dir, "stub"), "#!/bin/sh\nset -eu\necho body >> '"+marker+"'\necho out\n")
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("warm-up ran the body: stat err = %v", err)
	}
	out, err := exec.Command(stub).Output()
	if err != nil || string(out) != "out\n" {
		t.Fatalf("real run: out=%q err=%v", out, err)
	}
	if data, _ := os.ReadFile(marker); string(data) != "body\n" {
		t.Fatalf("body ran %q, want once", data)
	}
}

// TestWarmUpWaitsWhileTheStubIsOpenForWriting: a descriptor open for writing
// (as a parallel test's forked child holds one until it execs) makes Linux
// refuse the exec with ETXTBSY until it closes; the warm-up waits it out.
func TestWarmUpWaitsWhileTheStubIsOpenForWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stub.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(100 * time.Millisecond); f.Close() }()
	if out, err := warmUp(path, 5*time.Second); err != nil {
		t.Fatalf("warmUp: %v: %s", err, out)
	}
}
