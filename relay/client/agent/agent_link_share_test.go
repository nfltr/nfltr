// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestAgentLinkSharedPort: a share's agent takes QUIC on the UDP port the
// relay shares with the share carriers, by the agent link's ALPN; an agent
// that serves no share stays on TCP there and dials no QUIC. A relay that
// refuses the connection there (its token, a full QUIC pool) is asked once:
// TCP carries the link, within the head start, and the network's UDP is not
// remembered as failed (spec/SharePort.tla).
func TestAgentLinkSharedPort(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		share bool
		relay func(*fakeLinkRelay)
		quic  bool
		asked int32 // connections whose hello the relay read or its pool refused
	}{
		{name: "share", share: true, quic: true},
		{name: "no share"},
		{name: "refused", share: true, relay: func(r *fakeLinkRelay) { r.refuse.Store(5) }, asked: 1},
		{name: "full pool", share: true, relay: func(r *fakeLinkRelay) { r.poolFull.Store(true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newFakeLinkRelayALPNs(t, []string{dataplane.AgentLinkALPN})
				if tc.relay != nil {
					tc.relay(r)
				}
				refusals := r.refuse.Load()
				d := r.dialer(TransportAuto)
				d.share = tc.share
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default()}
				logger, winner := linkWinner()
				start := time.Now()
				go runAgentLink(ctx, d, testLinkToken, dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: r.udpAddr.Port, Shared: true}, ls, logger)
				node := r.won(t, winner)
				if up := time.Since(start); up > quicfirst.HeadStart+50*time.Millisecond {
					t.Errorf("the agent link was up after %v, want QUIC's head start or less", up)
				}
				if on := node == peerlink.Link(r.quic); on != tc.quic {
					t.Fatalf("the agent link is on QUIC: %v, want %v", on, tc.quic)
				}
				s := r.open(t, node, &pb.TCPData{TargetAddr: "x:1"})
				_, _ = s.Write([]byte("ok"))
				if _, err := io.ReadFull(s, make([]byte, 2)); err != nil {
					t.Fatal(err)
				}
				bubbleSleep(dataHelloTimeout)
				if n := r.quicBound.Load(); (n > 0) != tc.quic {
					t.Errorf("the relay bound %d QUIC connections", n)
				}
				if n := refusals - max(r.refuse.Load(), 0); tc.relay != nil && n != tc.asked {
					t.Errorf("the relay refused %d hellos, want %d: a shared port's refusal stands", n, tc.asked)
				}
				if quicfirst.FailedRecently(&r.udpFailures, quicfirst.NetworkKey("127.0.0.1", r.udpAddr.Port)) {
					t.Error("a refusal was remembered as a UDP failure")
				}
			})
		})
	}
}
