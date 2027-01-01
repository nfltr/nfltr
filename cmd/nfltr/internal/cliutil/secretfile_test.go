// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got, err := ReadSecretFile(write("ok", "secret-key\n", 0o600), "secret"); err != nil || got != "secret-key" {
		t.Fatalf("0600 file: %q, %v", got, err)
	}
	if _, err := ReadSecretFile(write("two", "a b\n", 0o600), "secret"); err == nil {
		t.Fatal("two words: want an error")
	}
	if runtime.GOOS != "windows" {
		_, err := ReadSecretFile(write("open", "leaked-secret\n", 0o644), "secret")
		if err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("0644 file: %v, want refused", err)
		}
		if strings.Contains(err.Error(), "leaked-secret") {
			t.Fatal("the error carries the key")
		}
	}
}

// TestKeyFileMode: the key file's mode check. The group's read bit is
// accepted only on a read-only mount (a Kubernetes Secret volume, whose
// files are root's with the pod's fsGroup: 0440); a writable file system
// still wants 0600.
func TestKeyFileMode(t *testing.T) {
	for _, c := range []struct {
		mode     os.FileMode
		readOnly bool
		ok       bool
	}{
		{0o600, false, true},
		{0o400, false, true},
		{0o440, false, false},
		{0o640, false, false},
		{0o440, true, true},
		{0o400, true, true},
		{0o444, true, false}, // others read
		{0o460, true, false}, // group write
		{0o450, true, false}, // group execute
		{0o404, true, false},
	} {
		err := keyFileModeErr("/k", c.mode, c.readOnly)
		if (err == nil) != c.ok {
			t.Errorf("mode %04o read-only %v: %v, want ok=%v", c.mode, c.readOnly, err, c.ok)
		}
	}
}
