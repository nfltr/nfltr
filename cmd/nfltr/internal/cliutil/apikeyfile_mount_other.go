// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !(linux || darwin || freebsd)

package cliutil

import "os"

// readOnlyMount: no read-only mount exception here (Windows has no mode
// check; other platforms keep the 0600 rule).
func readOnlyMount(*os.File) bool { return false }
