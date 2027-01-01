// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build democlock

package democlock

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestClockFileMovesTheClock: a democlock build reads the file at each
// call, and Changed fires when it moves.
func TestClockFileMovesTheClock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "clock")
	t.Setenv(Env, p)
	if Skew() != 0 {
		t.Fatal("no file, yet a skew")
	}
	changed := Changed(nil)
	if err := os.WriteFile(p, []byte("25h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := time.Until(Now()); d < 25*time.Hour-time.Minute {
		t.Fatalf("Now is %s ahead, want 25h", d)
	}
	select {
	case <-changed:
	case <-stalltest.After(5 * time.Second):
		t.Fatal("Changed did not fire on the moved clock")
	}
}
