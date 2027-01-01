// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package docgen

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCheckWritesThenCompares: with WriteEnv the document is written; a
// later compare of the same bytes passes and of other bytes fails.
func TestCheckWritesThenCompares(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv(WriteEnv, "1")
	Check(t, "docs/x.md", []byte("a\n"))
	t.Setenv(WriteEnv, "")
	Check(t, "docs/x.md", []byte("a\n"))
	stale := &testing.T{}
	done := make(chan struct{})
	go func() { defer close(done); Check(stale, "docs/x.md", []byte("b\n")) }()
	<-done
	if !stale.Failed() {
		t.Fatal("a stale document passed")
	}
}
