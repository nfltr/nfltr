// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/simnet"

	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/stuntest"
)

// TestAgentLinkPortAnswersSTUN: the agent link's QUIC socket (production's
// udp/443, the relay's own port, which a relay list's "stun" and an
// agent's browser_stun name) answers a STUN Binding request with the
// asker's own address, beside the agent link's QUIC (serveQUIC). Mutant:
// session-stun-not-served.
func TestAgentLinkPortAnswersSTUN(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	synctest.Test(t, func(t *testing.T) {
		n := simnet.NewDatagrams(1, simnet.DatagramFaults{Delay: time.Millisecond})
		simAgentLinkQUIC(t, n, cert)
		synctest.Wait() // serving (until then quic-go drops non-QUIC datagrams; a client retransmits)
		me := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 5000}
		got := stuntest.Binding(t, listenSimUDP(t, n, me), simRelayAddr)
		if !got.IP.Equal(me.IP) || got.Port != me.Port {
			t.Fatalf("STUN at %s mapped %s; want the asker's own %s", simRelayAddr, got, me)
		}
	})
}
