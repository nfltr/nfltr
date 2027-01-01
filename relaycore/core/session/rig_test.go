// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relaycore/internal/platform/tcprig"
)

// The TCP-tunnel rig is core/session/sessiontest/rig; these bind it to the
// real TCPDispatcher.

type (
	tunnelHarness = tcprig.Harness[*TCPDispatcher]
	harnessRelay  = tcprig.HarnessRelay
	harnessAgent  = tcprig.HarnessAgent
)

const (
	harnessAgentID     = tcprig.AgentID
	harnessAgentHeader = tcprig.AgentHeader

	relayCurrent = tcprig.RelayCurrent

	agentCurrent   = tcprig.AgentCurrent
	agentNoLink    = tcprig.AgentNoLink
	agentLinkFails = tcprig.AgentLinkFails
	agentQUIC      = tcprig.AgentQUIC
)

var rigOptions = tcprig.Options[*TCPDispatcher]{
	New: func(logger *slog.Logger, auxIdle time.Duration) *TCPDispatcher {
		d := NewTCPDispatcher(logger, nil, nil)
		if auxIdle > 0 {
			d.AuxIdle = auxIdle
		}
		return d
	},
	BindHeader: TCPBindHeader,
	HandleConn: func(ctx context.Context, d *TCPDispatcher, c net.Conn, agentID, target string) {
		d.HandleConn(ctx, c, TCPEndpoint{AgentID: agentID, TargetAddr: target})
	},
	RouteConnection: func(ctx context.Context, d *TCPDispatcher, c net.Conn, agentID string) {
		d.RouteConnection(ctx, c, agentID, "", "")
	},
	Streams: func(d *TCPDispatcher, agentID string) int {
		d.Mu.RLock()
		defer d.Mu.RUnlock()
		return len(d.All[agentID])
	},
	AnyStream: func(d *TCPDispatcher) bool {
		d.Mu.RLock()
		defer d.Mu.RUnlock()
		return len(d.All) > 0
	},
}

func startTunnelHarness(tb testing.TB, target string, e2ee *agent.E2EESetup, backend string) *tunnelHarness {
	tb.Helper()
	return tcprig.StartTunnelHarness(tb, rigOptions, target, e2ee, backend)
}

func startTunnelHarnessRTT(tb testing.TB, target string, e2ee *agent.E2EESetup, backend string, rtt time.Duration) *tunnelHarness {
	tb.Helper()
	return tcprig.StartTunnelHarnessRTT(tb, rigOptions, target, e2ee, backend, rtt)
}

func startTunnelHarnessWith(tb testing.TB, target string, e2ee *agent.E2EESetup, backend string, rtt time.Duration, old harnessRelay, ag harnessAgent) *tunnelHarness {
	tb.Helper()
	return tcprig.StartTunnelHarnessWith(tb, rigOptions, target, e2ee, backend, rtt, old, ag, 0)
}

func startHarness(tb testing.TB, rtt time.Duration, old harnessRelay, ag harnessAgent,
	run func(context.Context, pb.DispatcherClient, agent.RelayDialer, *slog.Logger),
	route func(context.Context, *TCPDispatcher, net.Conn)) *tunnelHarness {
	tb.Helper()
	return tcprig.StartHarness(tb, rigOptions, rtt, old, ag, 0, run, route)
}

var (
	upload           = tcprig.Upload[*TCPDispatcher]
	download         = tcprig.Download[*TCPDispatcher]
	echo             = tcprig.Echo[*TCPDispatcher]
	runConcurrent    = tcprig.RunConcurrent
	startHeapSampler = tcprig.StartHeapSampler
	waitGoroutines   = tcprig.WaitGoroutines
	startTarget      = tcprig.StartTarget
	serveTargets     = tcprig.ServeTargets
	targetHeader     = tcprig.TargetHeader
	waitUntil        = tcprig.WaitUntil
)
