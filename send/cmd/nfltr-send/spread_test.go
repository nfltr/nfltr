// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/nfltr/nfltr/relay/client/agent"
)

// TestSpreadIsForRelayedReceives: where the relay's legs ride TCP, a relayed
// receive spreads over more sessions; one that left those legs, punched as
// much as direct, does not.
func TestSpreadIsForRelayedReceives(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{agent.PathRelayed: true, agent.PathPunched: false, agent.PathDirect: false} {
		if got := spreads(path, func() bool { return true }); got != want {
			t.Errorf("a %s receive spreads: %v, want %v", path, got, want)
		}
	}
	if spreads(agent.PathRelayed, func() bool { return false }) {
		t.Error("a relayed receive whose legs ride QUIC spreads")
	}
}
