// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

// TestDefaultRelayInTestIsNoTestRelay: in a test, the relay nothing names
// is the never-resolving noTestRelay, never the production hostedRelay.
func TestDefaultRelayInTestIsNoTestRelay(t *testing.T) {
	t.Parallel()
	if got := defaultRelay(); got != noTestRelay || strings.Contains(got, "nfltr.xyz") {
		t.Fatalf("defaultRelay() in a test = %q, want %q", got, noTestRelay)
	}
	if !strings.HasSuffix(strings.TrimSuffix(noTestRelay, ":443"), ".invalid") {
		t.Fatalf("noTestRelay %q must be an .invalid name (RFC 6761)", noTestRelay)
	}
}
