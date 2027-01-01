// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !democlock

package democlock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReleaseBuildIgnoresTheClockFile: without -tags democlock (every
// release build: the Makefile's and the release's builds pass no such
// tag) a clock file a month ahead moves nothing.
func TestReleaseBuildIgnoresTheClockFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "clock")
	if err := os.WriteFile(p, []byte("744h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(Env, p)
	if On || Skew() != 0 {
		t.Fatalf("On %v, Skew %s", On, Skew())
	}
	if d := time.Until(Now()); d > time.Minute || d < -time.Minute {
		t.Fatalf("Now is %s off the wall clock", d)
	}
	ch := make(chan struct{})
	if Changed(ch) != (<-chan struct{})(ch) {
		t.Fatal("Changed watches a clock file")
	}
}
