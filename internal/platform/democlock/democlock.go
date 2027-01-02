// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package democlock is the one test clock nfltr's long-running commands
// read (nfltr up, serve, forward, daemon: their organisation checks, the
// keeper's renewal clock and the issuer-expiry warning; pipe, forward: why
// a session's grant is no longer in force): built with -tags
// democlock only, Now is the wall clock plus the duration the file
// NFLTR_DEMO_CLOCK_FILE names holds (read at each call), so a smoke or a
// test moves a real binary's clock by writing that file
// (a demo's, the hostile-relay lab). A release build
// (democlock_off.go) has no such hook: Now is time.Now and the variable is
// never read (TestReleaseBuildIgnoresTheClockFile).
package democlock

import "time"

// Env names the file whose duration moves the clock (democlock builds).
const Env = "NFLTR_DEMO_CLOCK_FILE"

// Now is the clock: time.Now, plus Skew in a democlock build.
func Now() time.Time { return time.Now().Add(Skew()) }
