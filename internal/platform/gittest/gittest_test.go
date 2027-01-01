// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package gittest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func run(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// A hook's GIT_DIR must not let a test's git init/config reach the repo it
// points at.
func TestIsolateKeepsGitOffTheInheritedRepo(t *testing.T) {
	Isolate(t) // the setup below must not touch an outer GIT_DIR either
	other := t.TempDir()
	run(t, other, "init", "-q")
	cfgPath := filepath.Join(other, ".git", "config")
	before, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	t.Setenv("GIT_WORK_TREE", other)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(other, ".git", "index"))

	Isolate(t)

	repo := t.TempDir()
	run(t, repo, "init", "-q")
	run(t, repo, "config", "user.email", "iso@example.com")
	run(t, repo, "config", "user.name", "Isolated")
	if _, err := os.Stat(filepath.Join(repo, ".git", "config")); err != nil {
		t.Fatalf("test repo was not initialised in its own dir: %v", err)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("the inherited repo's config changed:\n--- before\n%s\n--- after\n%s", before, after)
	}
	if v, ok := os.LookupEnv("GIT_DIR"); ok {
		t.Fatalf("GIT_DIR still set: %q", v)
	}
}
