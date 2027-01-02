// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2" // nosemgrep: math-random-used -- a test's ports, from its seed
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
)

// natNet is an internet in memory, for a test in a bubble: hosts behind a
// NAT each, some with IPv6 too, and a relay with two observers. A datagram
// takes natDelay. No host reaches another's private address.
type natNet struct {
	mu    sync.Mutex
	rnd   *rand.Rand
	hosts []*natHost
}

const natDelay = 20 * time.Millisecond

// natHost is one end: every NAT filters by address and port, and its IPv6
// firewall lets in only answers.
type natHost struct {
	n         *natNet
	private   netip.Addr
	public    netip.Addr // the NAT's; the host's own for the relay (private unset)
	v6        netip.Addr // unset: none
	hard      bool       // a new public port for every destination
	next      int
	socks     map[int]*natSock
	maps      map[natKey]int
	byPort    map[int]natKey
	open      map[natKey]bool // what a public port, or an IPv6 socket's, sent to
	datagrams int             // sent
}

// natKey is a port and a destination.
type natKey struct {
	port int
	to   netip.AddrPort
}

func (n *natNet) host(private, public, v6 string, hard bool) *natHost {
	h := &natHost{n: n, public: netip.MustParseAddr(public), hard: hard, next: 40000,
		socks: map[int]*natSock{}, maps: map[natKey]int{}, byPort: map[int]natKey{}, open: map[natKey]bool{}}
	if private != "" {
		h.private = netip.MustParseAddr(private)
	}
	if v6 != "" {
		h.v6 = netip.MustParseAddr(v6)
	}
	n.hosts = append(n.hosts, h)
	return h
}

func (h *natHost) listen(port int) (net.PacketConn, error) {
	h.n.mu.Lock()
	defer h.n.mu.Unlock()
	if port == 0 {
		for h.socks[h.next] != nil {
			h.next++
		}
		port = h.next
	}
	if h.socks[port] != nil {
		return nil, &net.OpError{Op: "listen", Net: "udp", Err: syscall.EADDRINUSE}
	}
	s := &natSock{h: h, port: port, in: make(chan memPacket, 4096), done: make(chan struct{}), rd: makePipeDeadline()}
	h.socks[port] = s
	return s, nil
}

// out is the address s's datagram to to leaves from; n.mu held.
func (h *natHost) out(port int, to netip.AddrPort) (from netip.AddrPort, ok bool) {
	if to.Addr().Is6() {
		h.open[natKey{-port, to}] = true
		return netip.AddrPortFrom(h.v6, uint16(port)), h.v6.IsValid() // #nosec G115 -- a port
	}
	if !h.private.IsValid() {
		return netip.AddrPortFrom(h.public, uint16(port)), true // #nosec G115 -- a port
	}
	k := natKey{port: port}
	if h.hard {
		k.to = to
	}
	p, ok := h.maps[k]
	for !ok {
		if p = 1024 + h.n.rnd.IntN(65536-1024); h.byPort[p] == (natKey{}) {
			h.maps[k], h.byPort[p], ok = p, k, true
		}
	}
	h.open[natKey{p, to}] = true
	return netip.AddrPortFrom(h.public, uint16(p)), true // #nosec G115 -- a port
}

// in is the socket a datagram from from to to reaches, nil for none; n.mu
// held.
func (n *natNet) in(from, to netip.AddrPort) *natSock {
	for _, h := range n.hosts {
		port := int(to.Port())
		switch {
		case to.Addr() == h.v6:
			if h.open[natKey{-port, from}] {
				return h.socks[port]
			}
		case to.Addr() == h.public && !h.private.IsValid():
			return h.socks[port]
		case to.Addr() == h.public && h.open[natKey{port, from}]:
			return h.socks[h.byPort[port].port]
		}
	}
	return nil
}

type natSock struct {
	h    *natHost
	port int
	in   chan memPacket
	done chan struct{}
	once sync.Once
	rd   pipeDeadline
}

func (s *natSock) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-s.in:
		return copy(b, p.b), p.from, nil
	case <-s.done:
		return 0, nil, net.ErrClosed
	case <-s.rd.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (s *natSock) WriteTo(b []byte, a net.Addr) (int, error) {
	select {
	case <-s.done:
		return 0, net.ErrClosed
	default:
	}
	to := a.(*net.UDPAddr).AddrPort()
	to = netip.AddrPortFrom(to.Addr().Unmap(), to.Port())
	n := s.h.n
	n.mu.Lock()
	defer n.mu.Unlock()
	s.h.datagrams++
	from, ok := s.h.out(s.port, to)
	if !ok {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.ENETUNREACH}
	}
	p := memPacket{b: append([]byte(nil), b...), from: net.UDPAddrFromAddrPort(from)}
	time.AfterFunc(natDelay, func() {
		n.mu.Lock()
		dst := n.in(from, to)
		n.mu.Unlock()
		if dst != nil {
			select {
			case dst.in <- p:
			default:
			}
		}
	})
	return len(b), nil
}

func (s *natSock) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.h.n.mu.Lock()
		delete(s.h.socks, s.port)
		s.h.n.mu.Unlock()
	})
	return nil
}

func (s *natSock) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv6unspecified, Port: s.port} }
func (s *natSock) SetDeadline(t time.Time) error      { return s.SetReadDeadline(t) }
func (s *natSock) SetReadDeadline(t time.Time) error  { s.rd.set(t); return nil }
func (s *natSock) SetWriteDeadline(t time.Time) error { return nil }

// natCell is the two ends of a pair: the client's NAT and the agent's, and
// who has IPv6.
type natCell struct {
	hardClient, hardAgent bool
	v6Client, v6Agent     bool
}

func (c natCell) String() string {
	kind := func(hard, v6 bool) string {
		s := NATEasy
		if hard {
			s = NATHard
		}
		if v6 {
			s += "+IPv6"
		}
		return s
	}
	return kind(c.hardClient, c.v6Client) + " to " + kind(c.hardAgent, c.v6Agent)
}

// natRun is one session of c's: its first path event after its round, when
// it came, the client's log and, once a punch won, how the session lost that
// connection: before it moved, or within 3 s of it (nil: it did not).
func natRun(t *testing.T, c natCell, seed uint64) (e PathEvent, took time.Duration, f PathFacts, died error) {
	t.Helper()
	settleAtEnd(t)
	n := &natNet{rnd: rand.New(rand.NewPCG(seed, 1))} // #nosec G404 -- a test's ports
	v6 := func(has bool, a string) string {
		if has {
			return a
		}
		return ""
	}
	relay := n.host("", "203.0.113.1", "", false)
	client := n.host("192.168.1.2", "198.51.100.1", v6(c.v6Client, "2001:db8:1::2"), c.hardClient)
	agent := n.host("192.168.2.2", "198.51.100.2", v6(c.v6Agent, "2001:db8:2::2"), c.hardAgent)
	sock := func(h *natHost, port int) net.PacketConn {
		pc, err := h.listen(port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	qadServerOn(t, sock(relay, 443))
	qadServerOn(t, sock(relay, 444)) // the second observer
	const qad = "203.0.113.1:443"

	r := newDirectRig(t, DirectOn, rigMem)
	r.lag = 2 * natDelay
	r.l.targets.qad = tunnelQAD(qad)
	ready := func(ep *DirectEndpoint, h *natHost) {
		ep.inMemory()
		port := uint16(ep.pc.LocalAddr().(*net.UDPAddr).Port) // #nosec G115 -- a port
		ep.hosts = []netip.AddrPort{netip.AddrPortFrom(h.private, port)}
		if h.v6.IsValid() {
			ep.hosts = append(ep.hosts, netip.AddrPortFrom(h.v6, port))
		}
		ep.bk.listen = h.listen
		guess := rand.New(rand.NewPCG(seed, 2))                                      // #nosec G404 -- a test's ports
		ep.bk.guess = func() uint16 { return uint16(1024 + guess.IntN(65536-1024)) } // #nosec G115 -- a port
	}
	table := r.l.targets.services
	old := table.direct
	pc := sock(agent, 0)
	ep := &DirectEndpoint{pc: pc, tr: &quic.Transport{Conn: pc}}
	ready(ep, agent)
	d, err := newDirectServerOn(ep, old.org, old.services, old.modes, old.logger)
	if err != nil {
		t.Fatal(err)
	}
	table.direct = d
	t.Cleanup(func() { closeTestDirect(d) })
	log := &PathLog{}
	cfg := r.d.cfg
	cfg.pc, cfg.paths = sock(client, 0), log
	if r.d, err = NewDirectClient(cfg); err != nil {
		t.Fatal(err)
	}
	ready(r.d.ep, client)
	dc := r.d
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		dc.stopPunch() // and the watches
		_ = dc.node.Drain(ctx)
		_ = dc.ep.Close()
	})
	var won atomic.Bool
	r.d.attempted = func(a punchAttempt) {
		if a.reason == "" {
			won.Store(true)
		}
	}
	start := time.Now()
	_, tc, events := r.session(t)
	go func() { _, _ = tc.Write([]byte("x")) }()
	select {
	case e = <-events:
	case <-after(t, 2*time.Minute):
		t.Fatal("no path event")
	}
	took, f = time.Since(start), log.Facts()
	if e.Path == PathRelayed && won.Load() {
		died = errors.New("before the session moved")
	}
	if e.Path != PathRelayed {
		var q *quic.Conn
		dc.mu.Lock()
		for _, p := range dc.pairs {
			if lp := p.live.Load(); lp != nil {
				q = lp.q
			}
		}
		dc.mu.Unlock()
		if q == nil {
			return e, took, f, errors.New("its connection ended before the word came")
		}
		pause(3 * time.Second)
		died = context.Cause(q.Context())
	}
	return e, took, f, died
}

// TestDirectNATs: which pairs of NATs a direct path comes up between, when,
// and what the client's log says of a pair none does: IPv6 at both ends
// needs no NAT's help; an easy pair is up at once; one hard NAT takes the
// guess at its port of the second attempt; two hard ones, IPv6 at one end
// only, never, and the round ends as the second attempt learns that both
// are hard, with no 5 s more of dialling.
// NATSIM_SEEDS runs more seeds, from NATSIM_FROM on, and prints each cell's
// rate; a win both ends did not keep fails it (TestGuessesTheClientsChoiceIsKept).
func TestDirectNATs(t *testing.T) {
	t.Parallel()
	seeds, _ := strconv.Atoi(os.Getenv("NATSIM_SEEDS"))
	from, _ := strconv.Atoi(os.Getenv("NATSIM_FROM"))
	for _, c := range []struct {
		natCell
		direct   bool
		attempts int
	}{
		{natCell{}, true, 1},
		{natCell{hardClient: true, hardAgent: true, v6Client: true, v6Agent: true}, true, 1},
		{natCell{hardAgent: true}, true, 2},
		{natCell{hardClient: true}, true, 2},
		{natCell{hardAgent: true, v6Agent: true}, true, 2},
		{natCell{hardClient: true, v6Agent: true}, true, 2},
		{natCell{hardClient: true, hardAgent: true, v6Agent: true}, false, 2},
		{natCell{hardClient: true, hardAgent: true, v6Client: true}, false, 2},
		{natCell{hardClient: true, hardAgent: true}, false, 2},
	} {
		t.Run(c.String(), func(t *testing.T) {
			t.Parallel()
			up, lost, tried := 0, 0, map[int]int{}
			var slowest time.Duration
			for i := range max(seeds, 1) {
				seed := from + i
				t.Run(fmt.Sprint(seed+1), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						e, took, f, died := natRun(t, c.natCell, uint64(seed+1)) // #nosec G115 -- a small seed
						slowest = max(slowest, took)
						tried[e.Attempts]++
						if e.Path != PathRelayed {
							up++
						}
						if died != nil {
							lost++
							t.Errorf("NATSIM seed %d: the won connection was lost: %v", seed+1, died)
						}
						if seeds > 0 {
							return
						}
						if died != nil || (e.Path != PathRelayed) != c.direct || e.Attempts != c.attempts {
							t.Errorf("after %v: %+v; %+v; its connection: %v", took, e, f, died)
						}
						if f.Guessed != (c.hardClient != c.hardAgent) || f.Own.IPv6 != c.v6Client || f.Peer.IPv6 != c.v6Agent || !f.TwoPublic || f.OnePublic {
							t.Errorf("the log: %+v", f)
						}
						if !c.direct && (f.Reason != ReasonNoAnswer || f.NAT != NATHard || f.PeerNAT != NATHard || took > 7*time.Second) {
							t.Errorf("after %v the log says %+v", took, f)
						}
					})
				})
			}
			t.Logf("NATSIM %s: direct %d of %d, %d wins lost, attempts %v, the slowest word after %.1f s", c, up, max(seeds, 1), lost, tried, slowest.Seconds())
		})
	}
}

// TestDirectHardPairGivesUpAtTheSecondOffer: between two hard NATs the round
// ends as the second attempt's offer names the agent's NAT, the first having
// dialled every address (its trace: relay spec/PunchRound.tla GiveUp).
func TestDirectHardPairGivesUpAtTheSecondOffer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		if e, took, _, _ := natRun(t, natCell{hardClient: true, hardAgent: true}, 1); e.Path != PathRelayed || e.Reason != ReasonNoAnswer || e.Attempts != 2 || took > 7*time.Second {
			t.Errorf("after %v: %+v", took, e)
		}
	})
}
