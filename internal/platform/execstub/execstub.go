// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package execstub writes fake executables (shell-script stubs of agent CLIs,
// git, ssh, ...) for tests that make product code exec them under a bounded
// timeout.
//
// macOS assesses a newly written executable on its first run (0.2-0.9s idle,
// several seconds under load), which outlasts short product bounds such as a
// 3s CLI probe and makes those tests flaky. Write runs each stub once, with no
// deadline, before returning, so the product's first exec is a warm one. The
// warm-up run exits before the script body, so it leaves no trace (counters,
// env dumps, recorded args) for the test to see.
//
// This package is imported only from _test.go files.
package execstub

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// WarmupEnv makes a stub written by Write exit 0 before its body runs.
const WarmupEnv = "NFLTR_EXECSTUB_WARMUP"

// Write writes script to path as an executable shell script, runs it once to
// finish the OS's first-exec assessment, and returns path. script must start
// with a POSIX shell shebang line (#!/bin/sh, #!/bin/bash, #!/usr/bin/env
// bash, ...). Rewriting a stub makes it a new executable: call Write again.
func Write(t testing.TB, path, script string) string {
	t.Helper()
	shebang, body, ok := strings.Cut(script, "\n")
	if !ok || !strings.HasPrefix(shebang, "#!") || !strings.HasSuffix(strings.TrimSpace(shebang), "sh") {
		t.Fatalf("execstub: %s: script must start with a shell shebang line, got %q", path, shebang)
	}
	guarded := shebang + "\n[ -z \"${" + WarmupEnv + ":-}\" ] || exit 0\n" + body
	if err := os.WriteFile(path, []byte(guarded), 0o755); err != nil {
		t.Fatalf("execstub: write %s: %v", path, err)
	}
	if out, err := warmUp(path, 5*time.Second); err != nil {
		t.Fatalf("execstub: warm-up run of %s: %v: %s", path, err, out)
	}
	return path
}

// warmUp runs the stub until it runs or fails for another reason than
// ETXTBSY. On Linux a process that a parallel test forks while path is open
// for writing keeps that descriptor until it execs (golang/go#22315), and
// exec fails with ETXTBSY until then. Once a run succeeds no process holds
// it, so the product's later exec cannot meet it either.
func warmUp(path string, busyFor time.Duration) ([]byte, error) {
	deadline := time.Now().Add(busyFor)
	for {
		cmd := exec.Command(path)
		cmd.Env = append(os.Environ(), WarmupEnv+"=1")
		out, err := cmd.CombinedOutput()
		if !errors.Is(err, syscall.ETXTBSY) || time.Now().After(deadline) {
			return out, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}
