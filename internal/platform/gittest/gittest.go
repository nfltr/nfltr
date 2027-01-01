// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package gittest isolates tests that run git from the developer's own
// repository and configuration.
//
// A test run from a git hook (pre-push, pre-commit) inherits GIT_DIR and
// friends, which make every `git init`, `git config` or `git commit` a test
// runs act on the developer's checkout instead of the test's temp repo.
// Isolate clears them for the rest of the test.
//
// This package is imported only from _test.go files.
package gittest

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var once sync.Once

// Isolate removes the GIT_* variables from the process environment (except the
// GIT_SSL_* ones a test sets to trust its own TLS origin and the
// GIT_CONFIG_GLOBAL/GIT_CONFIG_NOSYSTEM ones below) and, on its first call in
// the test binary, points HOME and GIT_CONFIG_GLOBAL at an empty temp dir and
// GIT_CONFIG_NOSYSTEM at 1, so git commands the test (or code it calls) runs
// inherit a clean environment.
//
// It changes the environment with os.Setenv rather than t.Setenv so that
// helpers shared with t.Parallel tests can call it; it is idempotent, and a
// HOME or GIT_CONFIG_GLOBAL a test sets itself after the first call is left
// alone. Call it before setting any GIT_* variable the test itself needs.
func Isolate(t testing.TB) {
	t.Helper()
	set := func(k, v string) {
		if err := os.Setenv(k, v); err != nil {
			t.Fatalf("gittest: set %s: %v", k, err)
		}
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch {
		case !strings.HasPrefix(k, "GIT_"), strings.HasPrefix(k, "GIT_SSL_"),
			k == "GIT_CONFIG_GLOBAL", k == "GIT_CONFIG_NOSYSTEM":
		default:
			if err := os.Unsetenv(k); err != nil {
				t.Fatalf("gittest: unset %s: %v", k, err)
			}
		}
	}
	once.Do(func() {
		home, err := os.MkdirTemp("", "gittest-home-")
		if err != nil {
			t.Fatalf("gittest: temp HOME: %v", err)
		}
		set("HOME", home)
		set("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
		set("GIT_CONFIG_NOSYSTEM", "1")
	})
	set("GIT_TERMINAL_PROMPT", "0")
}
