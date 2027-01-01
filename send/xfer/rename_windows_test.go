// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// The commit's moves are written through before the receiver answers OK
// (Windows has no directory fsync), and never replace an existing name.
func TestRenameWritesThrough(t *testing.T) {
	//serial: sets a package-level test hook (moveFileEx); parallel once it is per receive
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var flags uint32
	moveFileEx = func(from, to *uint16, f uint32) error { flags = f; return windows.MoveFileEx(from, to, f) }
	defer func() { moveFileEx = windows.MoveFileEx }()
	if err := renameNoReplace(root, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if flags&windows.MOVEFILE_WRITE_THROUGH == 0 || flags&windows.MOVEFILE_REPLACE_EXISTING != 0 {
		t.Fatalf("MoveFileEx flags %#x: want MOVEFILE_WRITE_THROUGH, without MOVEFILE_REPLACE_EXISTING", flags)
	}
}
