// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"log/slog"
	"net/http"
	"testing"

	"github.com/nfltr/nfltr/relay/client/agent"
)

// TestAuxTunnelNeverDialsRelayNamedTarget: an nfltr http tunnel lets the
// relay's raw sessions dial only a target the agent fixed (--tcp-forward)
// or, with EnableTCPTunnel (manage mode), the targets its relay manages by
// design; --e2ee alone serves E2EE sessions and no raw ones, so a hostile
// relay cannot reach the agent's network through it.
func TestAuxTunnelNeverDialsRelayNamedTarget(t *testing.T) {
	t.Parallel()
	e2ee, err := agent.NewE2EESetup("a", "", "", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	h := http.NotFoundHandler()
	routes := parseRoutes("http://localhost:3000")
	for _, tc := range []struct {
		name    string
		cfg     Config
		e2ee    *agent.E2EESetup
		wantNil bool
		wantRaw bool
		wantFwd string
	}{
		{name: "plain http: no tcp tunnel", cfg: Config{}, wantNil: true},
		{name: "e2ee alone: no raw sessions", cfg: Config{}, e2ee: e2ee},
		{name: "tcp-forward: raw sessions to its target", cfg: Config{TCPForwardAddr: "localhost:22"}, wantRaw: true, wantFwd: "localhost:22"},
		{name: "e2ee and tcp-forward", cfg: Config{TCPForwardAddr: "localhost:22"}, e2ee: e2ee, wantRaw: true, wantFwd: "localhost:22"},
		{name: "manage mode: relay-managed targets", cfg: Config{EnableTCPTunnel: true}, wantRaw: true},
	} {
		got, err := auxTunnel(&tc.cfg, tc.e2ee, routes, h)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (got == nil) != tc.wantNil {
			t.Fatalf("%s: tunnel %+v, want nil %v", tc.name, got, tc.wantNil)
		}
		if got == nil {
			continue
		}
		if got.RawTCP != tc.wantRaw || got.ForwardAddr != tc.wantFwd || got.E2EE != tc.e2ee {
			t.Fatalf("%s: RawTCP %v ForwardAddr %q E2EE %v, want %v %q %v", tc.name, got.RawTCP, got.ForwardAddr, got.E2EE != nil, tc.wantRaw, tc.wantFwd, tc.e2ee != nil)
		}
	}
}
