// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"slices"
	"testing"
)

// TestAdvertisedCapabilities: browse only with a default route to answer
// /browse/<agent>/; the caller's slice is left as it was.
func TestAdvertisedCapabilities(t *testing.T) {
	caps := []string{"browse", "terminal"}
	if got := advertisedCapabilities(caps, parseRoutes("http://localhost:8080,api=http://localhost:9000")); !slices.Equal(got, caps) {
		t.Errorf("with a root: %v, want %v", got, caps)
	}
	if got := advertisedCapabilities(caps, parseRoutes("web=http://localhost:8080")); !slices.Equal(got, []string{"terminal"}) {
		t.Errorf("services only: %v, want [terminal]", got)
	}
	if !slices.Equal(caps, []string{"browse", "terminal"}) {
		t.Errorf("caller's capabilities changed: %v", caps)
	}
}
