// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// An enrolled machine's `connect:` mappings present
// the machine certificate (transportcli TestDialConfigPresentsTheMachineCertificate).
func TestConnectMappingTakesTheMachineCertificate(t *testing.T) {
	machinetest.Enrolled(t, "relay.test")
	t.Setenv("NFLTR_SERVER", "relay.test:443")
	if _, err := Load(writeConfig(t, 0o600, "connect:\n  db: { target: home/db, listen: \":1\" }\n"), Common{}); err != nil {
		t.Fatalf("an enrolled machine's connect mapping: %v", err)
	}
}
