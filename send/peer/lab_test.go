// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
	"github.com/spf13/viper"
)

const relayName = "relay.test"

var settings sync.Once

// simLab is one relay, its boxes and its nf1 side, on a simulated network.
type simLab struct {
	n    *memnettest.Net
	box  *anonrelaytest.Relay
	nf1  *relaycoretest.Relay
	mid  *anonrelaytest.Lossy // on every connection to the relay
	life time.Duration        // how long its relay carries a session
	udp  atomic.Int64         // datagrams between the sides: a side that has the other's address sends some
}

func newLab(t *testing.T, lim anonshare.Limits, loss float64) *simLab {
	t.Helper()
	return newLabOn(t, lim, loss, false)
}

// newLabOn is newLab, its relay with a QUIC port too when quic.
func newLabOn(t *testing.T, lim anonshare.Limits, loss float64, quic bool) *simLab {
	t.Helper()
	settings.Do(func() { // never undone: every test here sets the same
		viper.Set("nf1.enabled", true)
		viper.Set("nf1.hosts", []string{relayName})
		viper.Set("nf1.anon.enabled", true)
		viper.Set("nf1.parked.enabled", true)
		viper.Set("nf1.source_max", 4) // of 16: a session that keeps connections it has left runs out soon
	})
	l := &simLab{life: lim.AppLife, n: memnettest.NewNet(1), mid: anonrelaytest.NewLossy(1, loss, 10*time.Millisecond)}
	router := anonrelaytest.NewLossRouter(1, loss, 10*time.Millisecond)
	router.SetDrop(func(qsimnet.Packet) bool { l.udp.Add(1); return false })
	l.n.Router, l.n.RelayQUIC = router, quic
	t.Cleanup(l.mid.Stop)
	l.box = anonrelaytest.NewSim(t, l.n, "share.sim", lim, nil)
	l.box.RV.NF1Hosts = []string{relayName}
	l.nf1 = relaycoretest.NewSimShares(t, l.n, "192.0.2.1", l.box.RV) // no address of ListenUDP
	return l
}

func (l *simLab) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return l.n.DialVia(ctx, addr, nil)
}

// options are one side's Options on l.
func (l *simLab) options(relayOnly bool) Options {
	return Options{Relay: relayName, RelayOnly: relayOnly, lab: &lab{
		http: l.mid.HTTPClient(l.n), base: l.box.URL,
		nf1: nfnet.Config{Relay: relayName, AgentRelay: l.nf1.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return l.dial(ctx, "tcp", l.nf1.Proxy)
		}},
		agent: func(ctx context.Context) context.Context {
			return agenttest.WithDirectNet(agenttest.WithDialRelay(ctx, l.dial), func() net.PacketConn { return l.n.ListenUDP() })
		},
	}}
}

// pair is a connected session's two sides.
func (l *simLab) pair(t *testing.T, relayOnly bool) (offered, joined *Session) {
	t.Helper()
	return l.pairOf(t, relayOnly, relayOnly)
}

// pairOf is pair with each side's RelayOnly.
func (l *simLab) pairOf(t *testing.T, offerer, joiner bool) (offered, joined *Session) {
	t.Helper()
	code, a, err := Offer(t.Context(), l.options(offerer))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	b, err := Join(t.Context(), code, l.options(joiner))
	if err != nil {
		t.Fatalf("Join: %v (%v)", err, a.Err())
	}
	t.Cleanup(func() { _ = b.Close() })
	return a, b
}

// inBubble runs f on a simulated clock.
func inBubble(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		t.Cleanup(func() { pause(31 * time.Second) }) // the direct path's goroutines end
		f(t)
	})
}

func pause(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// echo answers every stream s accepts with its own bytes, until it ends.
func echo(s *Session) {
	for {
		st, err := s.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(st, st)
			_ = st.Close()
		}()
	}
}
