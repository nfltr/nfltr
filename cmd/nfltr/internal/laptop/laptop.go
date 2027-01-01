// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package laptop holds what nfltr's programs do for a laptop's battery.
package laptop

import (
	"os"
	"runtime"
)

// laptopMaxProcs caps a client's GOMAXPROCS on darwin and windows
// (laptops) when the GOMAXPROCS environment variable is unset: fewer Ps
// spin less while relaying, with throughput and latency unchanged.
// Measured 2026-11-12; guarded by TestLaptopGOMAXPROCS.
const laptopMaxProcs = 2

// laptopGOMAXPROCS is the GOMAXPROCS to set, or 0 to keep the
// runtime's: an explicit GOMAXPROCS always wins, and the cap never raises.
func laptopGOMAXPROCS(goos string, envSet bool, current int) int {
	if envSet || (goos != "darwin" && goos != "windows") || current <= laptopMaxProcs {
		return 0
	}
	return laptopMaxProcs
}

// CapGOMAXPROCS caps GOMAXPROCS and returns what undoes it: the nfltr
// client keeps the cap for its life, the desktop app for each receive (its
// sends hash files on every core first, and are slower with the cap).
func CapGOMAXPROCS() (undo func()) {
	n := laptopGOMAXPROCS(runtime.GOOS, os.Getenv("GOMAXPROCS") != "", runtime.GOMAXPROCS(0))
	if n == 0 {
		return func() {}
	}
	was := runtime.GOMAXPROCS(n)
	return func() { runtime.GOMAXPROCS(was) }
}
