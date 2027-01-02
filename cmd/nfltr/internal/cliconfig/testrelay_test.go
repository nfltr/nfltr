// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliconfig

import (
	"strings"
	"testing"
)

// TestDefaultRelayInTestIsNoTestRelay: in a test, the relay nothing names is
// the never-resolving NoTestRelay, not the production DefaultServer.
func TestDefaultRelayInTestIsNoTestRelay(t *testing.T) {
	if got := DefaultRelay(); got != NoTestRelay || strings.Contains(got, "nfltr.xyz") {
		t.Fatalf("DefaultRelay() in a test = %q, want %q", got, NoTestRelay)
	}
	if !strings.HasSuffix(strings.TrimSuffix(NoTestRelay, ":443"), ".invalid") {
		t.Fatalf("NoTestRelay %q must be an .invalid name (RFC 6761): it never resolves", NoTestRelay)
	}
}
