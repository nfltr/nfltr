// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecert

import (
	"errors"
	"testing"
)

// The file is replaced durably: the directory is fsynced after the
// rename, and its error is the caller's (a power loss could otherwise
// bring the old file back after the call returned).
func TestWriteSyncsTheDirectory(t *testing.T) {
	dir := t.TempDir()
	failed := errors.New("dir fsync failed")
	var synced string
	syncDir := func(d string) error { synced = d; return failed }
	if err := (&Saved{}).store(dir, syncDir); !errors.Is(err, failed) {
		t.Fatalf("a failed directory fsync: %v, want it returned", err)
	}
	if synced != dir {
		t.Fatalf("fsynced %q, want the file's directory %q", synced, dir)
	}
}
