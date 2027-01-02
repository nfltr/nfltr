// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

// The zero-config token file is synced before it appears and its
// directory after: a failed sync is the caller's error and leaves no
// file, so the next start generates the token again (before, an unsynced
// file a crash left empty or torn was kept and failed to parse).
func TestZeroTokenIsDurable(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	failed := errors.New("sync failed")
	saved := tokenFS
	t.Cleanup(func() { tokenFS = saved })

	path := filepath.Join(t.TempDir(), "tokens")
	t.Setenv(tokenFileEnv, path)
	tokenFS.syncFile = func(*os.File) error { return failed }
	if err := writeZeroToken(quiet); !errors.Is(err, failed) {
		t.Fatalf("a failed file sync: %v, want it returned", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed write left the token file: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) != 0 {
		t.Fatalf("a failed write left %d files behind", len(ents))
	}

	tokenFS = saved
	var synced string
	tokenFS.syncDir = func(d string) error { synced = d; return failed }
	if err := writeZeroToken(quiet); !errors.Is(err, failed) || synced != filepath.Dir(path) {
		t.Fatalf("a failed directory sync: %v (synced %q), want it returned", err, synced)
	}

	tokenFS = saved
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := writeZeroToken(quiet); err != nil {
		t.Fatal(err)
	}
	if _, err := loadToken(); err != nil {
		t.Fatalf("the token written: %v", err)
	}
}
