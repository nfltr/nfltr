// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import "testing"

// TestE2EEStatusWording pins the only two things a CLI surface says about
// who can read a path.
func TestE2EEStatusWording(t *testing.T) {
	if got := E2EEStatus(true); got != "end to end: the relay can't read this" {
		t.Errorf("E2EEStatus(true) = %q", got)
	}
	if got := E2EEStatus(false); got != "the relay can read this" {
		t.Errorf("E2EEStatus(false) = %q", got)
	}
}
