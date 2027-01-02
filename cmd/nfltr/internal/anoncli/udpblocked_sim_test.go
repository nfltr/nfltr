// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	qsimnet "github.com/nfltr/quic-go/testutils/simnet"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
)

// noUDP is a network that drops every datagram.
type noUDP struct{ qsimnet.Router }

func (noUDP) SendPacket(qsimnet.Packet) error { return nil }

// TestShareWhereUDPIsBlocked: on a network that drops every datagram, an
// 8 MB share's legs to the relay ride TCP, where loss bounds each
// connection: at 150 ms round trip one carries 0.13 MB/s at 1 % loss and
// 0.07 at 3 % (measured; the cap of each connection here). The share
// spreads over 8 sessions, each a connection of its own on both parties'
// legs, and completes at 3 times one connection's rate or more, its start
// (about 9 s, half of the time here) included.
func TestShareWhereUDPIsBlocked(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		rate int64 // of one TCP connection
	}{{"1pct", 130_000}, {"3pct", 70_000}} {
		t.Run(tc.name, func(t *testing.T) { // one at a time: under -race each holds hundreds of MB
			synctest.Test(t, func(t *testing.T) {
				n := simNet(t)
				n.RelayQUIC = true
				n.Router = noUDP{anonrelaytest.NewLossRouter(1, 0, 0)}
				te := tenv(t)
				legs := anonrelaytest.NewLossy(1, 0, 75*time.Millisecond)
				legs.SetRate(tc.rate)
				t.Cleanup(legs.Stop)
				nf1Viper() // before the relay reads them
				nr := relaycoretest.NewSim(t, n, "10.0.0.1")
				dial := legs.HTTPClient(n).Transport.(*http.Transport).DialContext
				var dials atomic.Int32 // the receiver's connections to the relay
				te.nf1Relay = func(string) nfnet.Config {
					return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
						dials.Add(1)
						return dial(ctx, "tcp", nr.Proxy)
					}}
				}
				off := nfnet.DirectOff
				te.nf1Direct = &off
				quic := func(ctx context.Context) context.Context {
					ctx = agenttest.WithDirectNet(ctx, func() net.PacketConn { return n.ListenUDP() })
					return agenttest.WithRelayQUIC(ctx, nr.QUIC, nr.QUICTLS)
				}
				te.nf1Agent = func(ctx context.Context) context.Context { return quic(agenttest.WithDialRelay(ctx, dial)) }
				l := newNF1Lab(t)
				l.ctx = quic(l.ctx)
				const size = 8_000_000
				var slog, rlog pathLog
				start := time.Now()
				phoneShare(t, l, size, &slog, &rlog, nil)
				took := time.Since(start)
				mbs := size / 1e6 / took.Seconds()
				t.Logf("%.2f MB/s (%v), %d connections of the receiver", mbs, took, dials.Load())
				if want := 3 * float64(tc.rate) / 1e6; mbs < want {
					t.Errorf("%.2f MB/s, want %.2f or more: the share did not spread", mbs, want)
				}
			})
		})
	}
}
