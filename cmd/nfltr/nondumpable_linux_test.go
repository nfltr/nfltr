// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

// H4 guard: every nfltr process is non-dumpable on Linux.
func TestNfltrProcessIsNotDumpable(t *testing.T) {
	if v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || v != 0 {
		t.Fatalf("PR_GET_DUMPABLE = %d, %v; want 0 (same-uid processes could read this process's environ and memory)", v, err)
	}
}
