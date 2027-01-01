// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"

	"github.com/nfltr/nfltr/relay/client/grpcclient"
)

// A network change of this agent's host: its TCP
// connections to the relay (the primary gRPC stream, the agent link's
// connections) are bound to the address they were dialled from, and when
// that address goes (the host moved to another network, a NAT rebinding
// its host saw) nothing more crosses them and nothing says so: only the
// agent link's liveness noticed, 15 s later (LivenessDefault), and the
// agent was back about 20 s after the change (nfltr network-faults
// nat-rebind). On each change, once its burst settled (netSettle), the
// agent closes each such connection (grpcclient.CloseRelayConnsNotOn), so
// its stream fails at once and the agent redials from the new address on
// its relay redial schedule (relayoutage.RedialDelay, 250 ms first); its
// agent link resumes on the new primary (linkPark), which tells the relay
// to close the link's old TCP connections (linkGoneHeader). A connection whose
// address stays is kept, QUIC's too: it migrates with the next packet the
// agent sends, which it sends at once (linkPark.touch). Without a monitor (none
// opens here) the liveness timers notice, as before. An agent between
// connections dials again at each change (connectAgain): after a minute
// without its network its next try can be over a minute away.

// watchNet is the one place a change of the host's network is heard: until
// ctx ends it has, once per settled change, a redial that waits go at once
// (connectAgain), the direct paths' clients try again
// (directServer.netChanged), and the relay connections re-checked.
func (a *agent) watchNet(ctx context.Context) {
	m, err := a.netMonitor()
	if err != nil || m == nil {
		return
	}
	context.AfterFunc(ctx, func() { _ = m.Close() })
	go eachSettled(m.Changes(), netSettle, func() {
		select {
		case a.netChanged <- struct{}{}:
		default: // one waits
		}
		a.direct.Load().netChanged()
		a.park.touch()
		have, err := a.hostAddrs()
		if err != nil {
			return
		}
		// The next primary tells the relay its old TCP connections are
		// gone (linkGoneHeader) only when none was kept: the relay
		// closes every TCP one bound before.
		n, kept := a.park.closeTCP(func() (int, int) { return grpcclient.CloseRelayConnsNotOn(have) })
		if n == 0 {
			return
		}
		a.logger.Info("network changed: closed the relay connections from an address this host no longer has; reconnecting", "closed", n, "kept", kept)
	})
}
