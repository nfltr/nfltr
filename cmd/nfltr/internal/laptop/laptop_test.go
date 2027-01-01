// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package laptop

import (
	"runtime"
	"testing"
)

// TestLaptopGOMAXPROCS guards the laptop cap (measured 2026-11-12):
// darwin and windows cap at 2 when GOMAXPROCS is
// unset; an explicit GOMAXPROCS wins; the cap never raises; other OSes keep
// the runtime's value.
func TestLaptopGOMAXPROCS(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		goos    string
		envSet  bool
		current int
		want    int
	}{
		{"darwin", false, 10, 2},
		{"windows", false, 8, 2},
		{"darwin", true, 10, 0},
		{"windows", true, 1, 0},
		{"darwin", false, 2, 0},
		{"darwin", false, 1, 0},
		{"linux", false, 16, 0},
		{"android", false, 8, 0},
	} {
		if got := laptopGOMAXPROCS(c.goos, c.envSet, c.current); got != c.want {
			t.Errorf("laptopGOMAXPROCS(%q, env set %v, %d) = %d, want %d", c.goos, c.envSet, c.current, got, c.want)
		}
	}
}

// TestCapIsUndone: after the cap is undone GOMAXPROCS is what it was.
func TestCapIsUndone(t *testing.T) {
	//serial: it sets the process's GOMAXPROCS
	was := runtime.GOMAXPROCS(4)
	defer runtime.GOMAXPROCS(was)
	t.Setenv("GOMAXPROCS", "")
	undo := CapGOMAXPROCS()
	want := 4
	if n := laptopGOMAXPROCS(runtime.GOOS, false, 4); n > 0 {
		want = n
	}
	if got := runtime.GOMAXPROCS(0); got != want {
		t.Errorf("capped to %d, want %d", got, want)
	}
	if undo(); runtime.GOMAXPROCS(0) != 4 {
		t.Errorf("undone to %d, want 4", runtime.GOMAXPROCS(0))
	}
}
