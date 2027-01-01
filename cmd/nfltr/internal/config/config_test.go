// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

// The contract of `nfltr config` subcommands. All tests are hermetic: they
// override NFLTR_CONFIG via t.TempDir() so the real user config is never
// touched.

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// configTestSetup creates a temp config dir, sets NFLTR_CONFIG, and returns
// the config file path. Cleanup is automatic via t.Cleanup.
func configTestSetup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "nfltr.json")
	t.Setenv("NFLTR_CONFIG", cfgPath)
	return cfgPath
}

// captureConfigCmd runs `nfltr login args[1:]` and captures stdout/stderr.
// It restores os.Stdout/os.Stderr after the call.
func captureConfigCmd(t *testing.T, args []string) (stdout, stderr string, rc int) {
	t.Helper()

	// Redirect os.Stdout and os.Stderr via pipes so fmt.Print* output is
	// captured correctly.
	origStdout := os.Stdout
	origStderr := os.Stderr
	defer func() {
		os.Stdout = origStdout
		os.Stderr = origStderr
	}()

	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	rErr, wErr, err2 := os.Pipe()
	if err2 != nil {
		t.Fatalf("pipe stderr: %v", err2)
	}
	os.Stdout = wOut
	os.Stderr = wErr

	rc = LoginCmd(args[1:]) // args[0] is "login"

	_ = wOut.Close()
	_ = wErr.Close()

	var bufOut, bufErr bytes.Buffer
	if _, err := bufOut.ReadFrom(rOut); err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if _, err := bufErr.ReadFrom(rErr); err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	return bufOut.String(), bufErr.String(), rc
}
