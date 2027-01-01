// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"io"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// An end-to-end encrypted a tcp service entry of nfltr up's agent: (the default) dials only the target
// it fixed: its port on localhost, or --forward. Before: without --forward
// the agent dialled the open's TargetAddr, which the relay writes, and sent
// it the pinned client's plaintext (the agent SDK
// refuses such a session, relay
// TestE2EEOnlyTunnelRefusesRelayNamedTarget). A plain tunnel (--e2ee=false)
// fixes its target too: the relay could read its bytes, but
// must not reach the agent's network through it. Port 0 fixes no target,
// so it needs --forward.
func TestParseTCPArgsE2EEFixesTarget(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Setenv("NFLTR_TCP_FORWARD", "")
	t.Setenv("NFLTR_E2EE", "")
	for _, tc := range []struct {
		args    []string
		forward string
	}{
		{args: []string{"22"}, forward: "localhost:22"},
		{args: []string{"22", "--e2ee=true"}, forward: "localhost:22"},
		{args: []string{"22", "--forward", "db:5432"}, forward: "db:5432"},
		{args: []string{"22", "--e2ee=false"}, forward: "localhost:22"},
		{args: []string{"0", "--e2ee=false"}, forward: ""},
		{args: []string{"0", "--e2ee=false", "--forward", "db:5432"}, forward: "db:5432"},
		{args: []string{"0"}, forward: ""},
		{args: []string{"0", "--forward", "db:5432"}, forward: "db:5432"},
	} {
		svc, err := ParseTCPArgs(tc.args, io.Discard)
		switch {
		case err != nil:
			t.Errorf("%v: %v", tc.args, err)
		case svc.Agent.TCPForwardAddr != tc.forward:
			t.Errorf("%v: TCPForwardAddr %q, want %q", tc.args, svc.Agent.TCPForwardAddr, tc.forward)
		}
	}
}

// A tcp entry has no --allow-group: who connects to an end-to-end
// encrypted service is the organisation's access rules, and nfltr up
// refuses one on a machine not enrolled (upcli's agentIdentity).
func TestParseTCPArgsOrgMode(t *testing.T) {
	machinetest.EnrolledGuard(t)
	t.Setenv("NFLTR_TCP_FORWARD", "")
	t.Setenv("NFLTR_E2EE", "")
	for _, tc := range []struct {
		args  []string
		parse string
	}{
		{args: []string{"22"}},
		{args: []string{"22", "--e2ee=false"}},
		{args: []string{"22", "--allow-group", "db"}, parse: "allow-group"},
	} {
		_, err := ParseTCPArgs(tc.args, io.Discard)
		switch {
		case tc.parse != "":
			if err == nil || !strings.Contains(err.Error(), tc.parse) {
				t.Errorf("%v: %v, want an error naming %s", tc.args, err, tc.parse)
			}
			continue
		case err != nil:
			t.Errorf("%v: %v", tc.args, err)
			continue
		}
	}
}
