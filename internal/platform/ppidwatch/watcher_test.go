// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package ppidwatch

import (
	"testing"
	"time"
)

// A process whose parent is already init has no parent left to watch:
// Watch says so, so a caller that must go with its parent goes at once.
func TestWatchReportsAParentAlreadyGone(t *testing.T) {
	origGetppid := osGetppid
	t.Cleanup(func() { osGetppid = origGetppid })
	osGetppid = func() int { return 1 }
	if Watch(t.Context(), time.Millisecond, func() { t.Error("gone ran") }) {
		t.Fatal("Watch armed under init")
	}
	osGetppid = func() int { return 42 }
	if !Watch(t.Context(), time.Hour, func() {}) {
		t.Fatal("Watch did not arm under a live parent")
	}
}
