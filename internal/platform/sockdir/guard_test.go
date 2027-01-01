// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sockdir_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var bindsUnix = regexp.MustCompile(`net\.Listen(Unix)?\("unix|"unix:" ?\+`)

// TestSocketTestsUseSockdir: a test file that binds a unix socket takes its
// directory from sockdir.Make, never t.TempDir or os.MkdirTemp(""): under
// a long TMPDIR those are longer than sun_path (the
// stress-race target failed TestUpAgentThroughLocalRelay so).
func TestSocketTestsUseSockdir(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if r, _ := filepath.Rel(root, path); r == "relay" || r == "relaycore" || r == "send" || r == "pipe" || r == "closed" {
				return filepath.SkipDir // its own copy of this check (stack)
			}
		}
		if d.IsDir() && (d.Name() == "vendor" || d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".")) && path != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, filepath.Join("sockdir", "guard_test.go")) {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 -- this repository's own sources
		if err != nil {
			return err
		}
		if bindsUnix.Match(src) && !strings.Contains(string(src), "sockdir.") {
			t.Errorf("%s binds a unix socket: take its directory from sockdir.Make (t.TempDir can be longer than sun_path)", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
