// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
)

// v1SurfaceGolden is the frozen v1 command surface:
// one line per public
// command path with its public flags.
const v1SurfaceGolden = "testdata/v1-surface.golden"

// TestV1SurfaceIsExactly is the freeze: the public commands, subcommands
// and flags equal the golden file. Adding, removing or renaming a public
// name fails here until the golden file changes in the same commit
// (UPDATE_V1_SURFACE=1 rewrites the file).
func TestV1SurfaceIsExactly(t *testing.T) {
	t.Parallel()
	var lines []string
	for _, c := range docTreeForTest(t).Commands {
		if c.Audience != cliapp.AudiencePublic {
			continue
		}
		line := strings.Join(c.Path, " ")
		for _, f := range c.Flags {
			line += " --" + f.Name
		}
		lines = append(lines, line)
	}
	slices.Sort(lines)
	got := strings.Join(lines, "\n") + "\n"
	if os.Getenv("UPDATE_V1_SURFACE") == "1" {
		if err := os.WriteFile(v1SurfaceGolden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(v1SurfaceGolden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("the public command surface differs from %s (the v1 freeze: change it only deliberately):\ngot:\n%s", v1SurfaceGolden, got)
	}
}

// TestReleaseHasNoDocsCommand: `docs generate` exists only in a -tags
// nfltr_docsgen build (make docs-generate, the tests' binary); this test
// binary, built as the release is, has no docs command.
func TestReleaseHasNoDocsCommand(t *testing.T) {
	t.Parallel()
	if _, ok := commandHandlers["docs"]; ok {
		t.Fatal("the release build dispatches nfltr docs")
	}
	for _, c := range registry {
		if c.Name == "docs" {
			t.Fatal("the release build's registry has docs")
		}
	}
}
