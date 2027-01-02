// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
)

// outages are the times with no network that a session outlives, on a direct
// path and through the relay, whoever lost it.
var outages = []time.Duration{3 * time.Second, 5 * time.Second, 40 * time.Second}

// goneWithin bounds when both sides know that no network came back.
const goneWithin = 2 * time.Minute

// A session goes on after its network was away: what both sides wrote before,
// during and after arrives once and in order.
func TestNoNetwork(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		relayOnly, quic bool
	}{{true, true}, {true, false}, {false, true}, {false, false}} {
		for _, who := range []string{"both", "offerer", "joiner"} {
			for _, out := range outages {
				t.Run(fmt.Sprintf("relayOnly=%v/quic=%v/%s/%v", c.relayOnly, c.quic, who, out), func(t *testing.T) {
					t.Parallel()
					inBubble(t, func(t *testing.T) { noNetwork(t, c.relayOnly, c.quic, who, out) })
				})
			}
		}
	}
}

// A network that does not come back ends the session on both sides.
func TestNoNetworkAnyMore(t *testing.T) {
	t.Parallel()
	for _, relayOnly := range []bool{true, false} {
		t.Run(fmt.Sprintf("relayOnly=%v", relayOnly), func(t *testing.T) {
			t.Parallel()
			inBubble(t, func(t *testing.T) {
				p := newOutagePair(t, relayOnly, true)
				start := time.Now()
				p.lose("both", 10*time.Minute)
				<-p.a.Done()
				<-p.b.Done()
				t.Logf("both ended within %v", time.Since(start))
				if took := time.Since(start); !errors.Is(p.a.Err(), ErrPeerGone) || !errors.Is(p.b.Err(), ErrPeerGone) || took > goneWithin {
					t.Errorf("after %v: %v and %v, want ErrPeerGone within %v", took, p.a.Err(), p.b.Err(), goneWithin)
				}
			})
		})
	}
}

// A side whose program was killed is gone for the other after 20 seconds: its
// system closes its connections to the relay, which tells.
func TestKilled(t *testing.T) {
	t.Parallel()
	for _, relayOnly := range []bool{true, false} {
		for _, who := range []string{"offerer", "joiner"} {
			t.Run(fmt.Sprintf("relayOnly=%v/%s", relayOnly, who), func(t *testing.T) {
				t.Parallel()
				inBubble(t, func(t *testing.T) {
					p := newOutagePair(t, relayOnly, true)
					other := p.a
					if who == "offerer" {
						other = p.b
					}
					start := time.Now()
					p.lose(who, time.Hour)
					p.sides[who].mid.Stop()
					<-other.Done()
					took := time.Since(start)
					t.Logf("told after %v", took)
					if !errors.Is(other.Err(), ErrPeerGone) || took < anonshare.PeerLeftAfter || took > anonshare.PeerLeftAfter+2*time.Second {
						t.Errorf("after %v: %v, want ErrPeerGone after %v", took, other.Err(), anonshare.PeerLeftAfter)
					}
				})
			})
		}
	}
}

// outageSide is one side's own way to the network: its connections to the
// relay and its UDP sockets.
type outageSide struct {
	mid *anonrelaytest.Lossy
	mu  sync.Mutex
	udp map[string]bool
}

func (s *outageSide) has(p qsimnet.Packet) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udp[p.From.String()] || s.udp[p.To.String()]
}

// outagePair is a session whose sides lose their networks apart.
type outagePair struct {
	l     *simLab
	a, b  *Session
	sides map[string]*outageSide
}

func newOutagePair(t *testing.T, relayOnly, quic bool) *outagePair {
	t.Helper()
	return newOutagePairOn(t, anonshare.DefaultLimits, relayOnly, quic)
}

// newOutagePairOn is newOutagePair at a relay with the limits lim.
func newOutagePairOn(t *testing.T, lim anonshare.Limits, relayOnly, quic bool) *outagePair {
	t.Helper()
	p := &outagePair{l: newLabOn(t, lim, 0, quic), sides: map[string]*outageSide{}}
	options := func(name string) Options {
		s := &outageSide{mid: anonrelaytest.NewLossy(1, 0, 10*time.Millisecond), udp: map[string]bool{}}
		t.Cleanup(s.mid.Stop)
		p.sides[name] = s
		o := p.l.options(relayOnly)
		o.lab.http = s.mid.HTTPClient(p.l.n)
		via := o.lab.http.Transport.(*http.Transport).DialContext
		o.lab.nf1.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return via(ctx, "tcp", p.l.nf1.Proxy) }
		o.lab.agent = func(ctx context.Context) context.Context {
			ctx = agenttest.WithDirectNet(agenttest.WithDialRelay(ctx, via), func() net.PacketConn {
				pc := p.l.n.ListenUDP()
				s.mu.Lock()
				defer s.mu.Unlock()
				s.udp[pc.LocalAddr().String()] = true
				return pc
			})
			if quic {
				ctx = agenttest.WithRelayQUIC(ctx, p.l.nf1.QUIC, p.l.nf1.QUICTLS)
			}
			return ctx
		}
		return o
	}
	code, a, err := Offer(t.Context(), options("offerer"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	b, err := Join(t.Context(), code, options("joiner"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	p.a, p.b = a, b
	pause(30 * time.Second)
	if a.Direct() == relayOnly {
		t.Fatalf("direct: %v, RelayOnly %v", a.Direct(), relayOnly)
	}
	return p
}

// lose takes who's network ("both": each one's) away for out.
func (p *outagePair) lose(who string, out time.Duration) {
	back := time.Now().Add(out)
	var lost []*outageSide
	for name, s := range p.sides {
		if who == "both" || who == name {
			lost = append(lost, s)
			s.mid.Blackout(out)
		}
	}
	p.l.n.Router.(*anonrelaytest.LossRouter).SetDrop(func(q qsimnet.Packet) bool {
		return time.Now().Before(back) && slices.ContainsFunc(lost, func(s *outageSide) bool { return s.has(q) })
	})
}

func noNetwork(t *testing.T, relayOnly, quic bool, who string, out time.Duration) {
	p := newOutagePair(t, relayOnly, quic)
	const every = 20 * time.Millisecond
	n := uint64((out + 30*time.Second) / every)
	st, err := p.a.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := p.b.Accept(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ends := make(chan error, 4)
	var back atomic.Int64     // when the network is back
	var again [2]atomic.Int64 // each side's first block after that
	for side, s := range []*Stream{st, other} {
		go func() { // its blocks, each with its number
			block := make([]byte, 1000)
			for i := range n {
				binary.BigEndian.PutUint64(block, i)
				if _, err := s.Write(block); err != nil {
					ends <- fmt.Errorf("write %d: %w", i, err)
					return
				}
				pause(every)
			}
			ends <- s.CloseWrite()
		}()
		go func() {
			block := make([]byte, 1000)
			for i := range n {
				if _, err := io.ReadFull(s, block); err != nil {
					ends <- fmt.Errorf("read %d: %w", i, err)
					return
				}
				if now := time.Now().UnixNano(); back.Load() != 0 && now > back.Load() {
					again[side].CompareAndSwap(0, now)
				}
				if got := binary.BigEndian.Uint64(block); got != i {
					ends <- fmt.Errorf("block %d arrived in place of %d", got, i)
					return
				}
			}
			if _, err := s.Read(block); err != io.EOF {
				ends <- fmt.Errorf("after the last block: %v, want io.EOF", err)
				return
			}
			ends <- nil
		}()
	}
	pause(5 * time.Second)
	start := time.Now()
	back.Store(start.Add(out).UnixNano())
	p.lose(who, out)
	for range cap(ends) {
		if err := <-ends; err != nil {
			t.Errorf("%v after the network went: %v", time.Since(start), err)
		}
	}
	for side := range again {
		at := time.Unix(0, again[side].Load())
		if late := at.Sub(start.Add(out)); late > 12*time.Second { // a dial that began without a network ends within 10
			t.Errorf("the first block came %v after the network was back", late)
		}
	}
	if p.a.Err() != nil || p.b.Err() != nil {
		t.Errorf("the sides ended: %v and %v", p.a.Err(), p.b.Err())
	}
}
