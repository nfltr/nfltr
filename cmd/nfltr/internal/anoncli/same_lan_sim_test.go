// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"cmp"
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	qsimnet "github.com/nfltr/quic-go/testutils/simnet"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// Two devices on one LAN (2 ms one way) whose relay is 150 ms away (75 ms
// one way, 256 KiB/s a connection): when a share between them goes direct,
// and what a LAN that is blocked, late or dying costs it.

// sameLAN is one such share.
type sameLAN struct {
	quic  bool                                             // the relay legs run on QUIC, else on TCP
	up    func(sinceAccept time.Duration, moved bool) bool // the LAN carries datagrams (nil: always)
	bytes int                                              // the big file's size
	// The start's own rows (start_rtt_sim_test.go): the relay's distance one
	// way (0: 75 ms), the two devices' from each other (0: 2 ms), no rate
	// limit, and each TCP connection to a relay up only after the two round
	// trips its TCP and TLS handshakes take (the lab's connections are plain
	// and up at once).
	oneWay, apart  time.Duration
	unrated, shook bool
	rate           int64 // the relay's, in bytes a second a connection (0: 256 KiB)

	claim      time.Time
	firstClaim time.Duration // the claim's start to the receiver's first bytes
	mu         sync.Mutex
	accept     time.Time
	first      time.Duration // the accept to the receiver's first 256 KiB chunk
	direct     time.Duration // ... to the receiver's first move to a direct path (0: none)
	relayed    int64         // what the receiver had then
	accepted   bool
	moved      bool
	paths      []string
	between    int         // the datagrams one device sent to the other
	asked      []time.Time // the first packets of the sender's new QUIC connections to the relay: its agent's link, then its question for its own address
}

// lanRouter sends between the two devices over lan while it is up, all
// else over wan.
type lanRouter struct {
	lan, wan *anonrelaytest.LossRouter
	up       func() bool
	toRelay  func(p qsimnet.Packet)
}

func (r lanRouter) AddNode(a net.Addr, rcv qsimnet.PacketReceiver) {
	r.lan.AddNode(a, rcv)
	r.wan.AddNode(a, rcv)
}

func (r lanRouter) SendPacket(p qsimnet.Packet) error {
	if !strings.HasPrefix(p.To.String(), "10.8.") || !strings.HasPrefix(p.From.String(), "10.8.") {
		r.toRelay(p)
		return r.wan.SendPacket(p)
	}
	if !r.up() {
		return nil // lost
	}
	return r.lan.SendPacket(p)
}

// deviceSockets opens a device's UDP sockets: each at a port of its own.
func deviceSockets(n *memnettest.Net, a netip.Addr) func() net.PacketConn {
	var mu sync.Mutex
	next := udpAt(a)
	return func() net.PacketConn {
		mu.Lock()
		defer mu.Unlock()
		at := *next
		next.Port++
		return n.ListenUDPAt(&at)
	}
}

func (s *sameLAN) lanUp() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.between++
	if s.up == nil || !s.accepted {
		return true
	}
	return s.up(time.Since(s.accept), s.moved)
}

func (s *sameLAN) sentToRelay(p qsimnet.Packet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(p.Data) > 0 && p.Data[0]&0xf0 == 0xc0 && strings.HasPrefix(p.From.String(), phoneSender.String()+":") { // a QUIC v1 Initial
		s.asked = append(s.asked, time.Now())
	}
}

// lab is the network of such a share, before it starts; inside the bubble.
func (s *sameLAN) lab(t *testing.T) *nf1Lab {
	t.Helper()
	oneWay, apart := cmp.Or(s.oneWay, 75*time.Millisecond), cmp.Or(s.apart, 2*time.Millisecond)
	rate := int64(256 << 10)
	if s.unrated {
		rate = 0
	} else if s.rate != 0 {
		rate = s.rate
	}
	n := simNet(t)
	n.RelayQUIC = s.quic
	wan := anonrelaytest.NewLossRouter(2, 0, oneWay)
	wan.SetRate(rate, 0)
	n.Router = lanRouter{lan: anonrelaytest.NewLossRouter(1, 0, apart), wan: wan, up: s.lanUp, toRelay: s.sentToRelay}
	legs := anonrelaytest.NewLossy(1, 0, oneWay)
	legs.SetRate(rate)
	t.Cleanup(legs.Stop)
	l := newNF1Lab(t)
	l.relay.RV.Drain = s.shook // the released relay's default (anon.share.carrier_drain): its carriers resume
	te := tenv(t)
	te.nf1Direct = nil
	nr := relaycoretest.NewSim(t, n, "10.0.1.1")
	dial := legs.HTTPClient(n).Transport.(*http.Transport).DialContext
	if s.shook {
		dial = shaken(dial, 4*oneWay)
	}
	te.nf1Relay = func(string) nfnet.Config {
		return nfnet.Config{Relay: simNF1Host, AgentRelay: nr.GRPC, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return dial(ctx, "tcp", nr.Proxy)
		}}
	}
	tr := lossyTrust(t, legs)
	ht := tr.http.Transport.(*http.Transport)
	ht.DialContext, ht.DialTLSContext = dial, dial
	te.trust.Store(tr)
	l.claiming = func() { s.claim = time.Now() }
	on := func(ctx context.Context, a netip.Addr) context.Context {
		ctx = agenttest.WithFailingInterfaces(agenttest.WithDirectNet(ctx, deviceSockets(n, a)))
		if s.quic {
			ctx = agenttest.WithRelayQUIC(ctx, nr.QUIC, nr.QUICTLS)
		}
		return ctx
	}
	sender := &agent.DeviceNet{}
	sender.SetAddrs([]netip.Addr{phoneSender})
	te.nf1Agent = func(ctx context.Context) context.Context {
		return agent.WithDeviceNet(on(agenttest.WithDialRelay(ctx, dial), phoneSender), sender)
	}
	te.dev.SetAddrs([]netip.Addr{phoneReceiver})
	l.ctx = on(l.ctx, phoneReceiver)
	te.acceptHook = func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.accept, s.accepted = time.Now(), true
	}
	return l
}

// run runs the share to its end: every file byte-exact at the receiver
// (phoneShare); inside the bubble.
func (s *sameLAN) run(t *testing.T) {
	t.Helper()
	l := s.lab(t)
	var got int64
	var slog, rlog pathLog
	rlog.seen = func(direct bool, reason string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.paths = append(s.paths, reason)
		if direct && s.direct == 0 {
			s.moved, s.direct, s.relayed = true, time.Since(s.accept), got
		}
	}
	phoneShare(t, l, s.bytes, &slog, &rlog, func(b int64) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.firstClaim == 0 && b > 0 {
			s.firstClaim = time.Since(s.claim)
		}
		if got = b; s.first == 0 && b >= 256<<10 {
			s.first = time.Since(s.accept)
		}
	})
	t.Logf("first chunk %v, direct %v with %d bytes relayed, paths %v", s.first, s.direct, s.relayed, s.paths)
}

// shaken is dial whose connections are up d later: their handshakes.
func shaken(dial func(context.Context, string, string) (net.Conn, error), d time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		w, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		<-w.Done()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return dial(ctx, network, addr)
	}
}

// legKinds runs f with the relay legs on TCP and on QUIC.
func legKinds(t *testing.T, f func(t *testing.T, quic bool)) {
	for name, quic := range map[string]bool{"tcp": false, "quic": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { f(t, quic) })
		})
	}
}

// TestSameLANDirectWithinTwoSeconds: the share is direct within 2 s of the
// pairing and under 256 KiB of it went through the relay (the first
// direct control session opens beside the first session; an exchange that
// began after it took 3.0 s on TCP and 3.5 s on QUIC).
func TestSameLANDirectWithinTwoSeconds(t *testing.T) {
	t.Parallel()
	legKinds(t, func(t *testing.T, quic bool) {
		s := &sameLAN{quic: quic, bytes: 8 << 20}
		s.run(t)
		if s.direct == 0 || s.direct > 2*time.Second {
			t.Errorf("direct %v after the accept, want within 2s", s.direct)
		}
		if s.relayed >= 256<<10 {
			t.Errorf("%d bytes went through the relay, want under 256 KiB", s.relayed)
		}
	})
}

// TestSameLANBlockedFirstByteNoLater: where no datagram passes between the
// two (a guest network's isolation) the share runs relayed all along, and
// its first chunk comes no later than it did before the first direct
// control session opened beside the session.
func TestSameLANBlockedFirstByteNoLater(t *testing.T) {
	t.Parallel()
	legKinds(t, func(t *testing.T, quic bool) {
		s := &sameLAN{quic: quic, bytes: 2 << 20, up: func(time.Duration, bool) bool { return false }}
		s.run(t)
		if s.direct != 0 {
			t.Errorf("direct after %v on a blocked LAN", s.direct)
		}
		want := 3 * time.Second // measured before: at most 2.993 s in 600 runs
		if quic {
			want = 4 * time.Second // ... 3.57 s in the middle and at most 3.72 s in 2,000 runs; since: 3.34 s and 3.74 s
		}
		if s.first == 0 || s.first > want {
			t.Errorf("the first chunk came %v after the accept, want within %v", s.first, want)
		}
	})
}

// TestSameLANAppearsLate: the LAN carries nothing for the first 8 s (a
// permission prompt, a radio asleep): the share runs relayed meanwhile and
// goes direct once it does.
func TestSameLANAppearsLate(t *testing.T) {
	t.Parallel()
	legKinds(t, func(t *testing.T, quic bool) {
		const late = 8 * time.Second
		s := &sameLAN{quic: quic, bytes: 16 << 20, up: func(d time.Duration, _ bool) bool { return d >= late }}
		s.run(t)
		if s.direct < late || s.direct > late+5*time.Second {
			t.Errorf("direct %v after the accept, want within 5s of the LAN's %v", s.direct, late)
		}
		if s.first == 0 || s.first > late {
			t.Errorf("the first chunk came %v after the accept: the relay did not carry the share meanwhile", s.first)
		}
	})
}

// TestSameLANDiesAfterTheSwitch: the LAN dies the moment the receiver is
// on the direct path: the share goes back to the relay and completes.
func TestSameLANDiesAfterTheSwitch(t *testing.T) {
	t.Parallel()
	legKinds(t, func(t *testing.T, quic bool) {
		s := &sameLAN{quic: quic, bytes: 4 << 20, up: func(_ time.Duration, moved bool) bool { return !moved }}
		s.run(t)
		if s.direct == 0 {
			t.Error("the share never went direct")
		}
	})
}
