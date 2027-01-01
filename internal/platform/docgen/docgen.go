// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package docgen keeps documents rendered from code current. A drift test
// renders its document and calls Check: with NFLTR_DOCS_WRITE=1 (what
// `make docs-generate` sets) Check writes the file, otherwise it fails the
// test when the committed file differs. docs/reference/README.md lists the
// documents and their sources.
package docgen

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// WriteEnv is the variable that makes Check write instead of compare.
const WriteEnv = "NFLTR_DOCS_WRITE"

// Root returns the module root: the nearest directory above the working
// directory holding go.mod.
func Root(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("docgen: no go.mod above the working directory")
		}
		dir = parent
	}
}

// Check writes got to rel (relative to Root) when WriteEnv is 1, and
// otherwise fails t when the committed file differs from got.
func Check(t testing.TB, rel string, got []byte) {
	t.Helper()
	path := filepath.Join(Root(t), rel)
	if os.Getenv(WriteEnv) == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil { // #nosec G306 -- a committed document, world-readable like every tracked file
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) // #nosec G304 -- a repository path the test names
	if err != nil {
		t.Fatalf("%s: %v (run make docs-generate)", rel, err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("%s is stale: it differs from what the code renders (run make docs-generate and commit the result)", rel)
	}
}
