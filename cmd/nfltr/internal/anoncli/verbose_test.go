// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import "testing"

// TestVerboseTurnsOnDebugLog: VERBOSE=1 (the tcp and http commands'
// switch) gives send and receive the debug log; unset, none.
func TestVerboseTurnsOnDebugLog(t *testing.T) {
	//serial: sets VERBOSE (t.Setenv) and the process's debug log (SetDebugLog), which every share writes to
	defer SetDebugLog(nil)
	SetDebugLog(nil)
	t.Setenv("VERBOSE", "")
	verbose()
	if debugLog.Load() != nil {
		t.Fatal("debug log on without VERBOSE")
	}
	t.Setenv("VERBOSE", "1")
	verbose()
	if debugLog.Load() == nil {
		t.Fatal("VERBOSE=1: no debug log")
	}
}
