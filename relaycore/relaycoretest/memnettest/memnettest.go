// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package memnettest is an in-memory network for tests in a testing/synctest
// bubble: streams, listeners and UDP sockets with no socket and no real
// clock.
package memnettest

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded test network, not a secret
	"net"
	"net/http"
	"sync"

	"github.com/nfltr/link/simnet"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
)

// Net is an in-memory network for tests in a testing/synctest bubble:
// no socket, no real clock. A stream is a link/simnet Pair whose bytes
// are delivered as they are written (a write never blocks: an unbounded
// socket buffer, so a writer holding a mutex never stalls the bubble).
// Its UDP (relaychain's legs, QUIC) is quic-go's simnet: Router carries
// every datagram (a PerfectRouter; set another, a loss router, before
// the first ListenUDP). Hosts are names ("r1.sim:80"); a dial to a host
// nobody listens on is refused. Make it, and everything that uses it,
// inside the bubble.
type Net struct {
	Router qsimnet.Router
	// RelayQUIC: a relay core started on the Net at an IPv4 host
	// (relaycoretest.NewSim, NewSimReplicas) serves QUIC on the Net's
	// UDP at host:443 too (relaycoretest.Relay.QUIC). Set it before the
	// relay starts, and give the relay a host no other socket has:
	// ListenUDP hands out 10.0.0.1:443, 10.0.0.2:443, ... in order, and
	// a second socket at an address takes the first one's packets.
	RelayQUIC bool
	// ShareQUIC: that port is a share relay's one UDP port, the share
	// carriers' (anonshare.ListenQUIC), which the agent link shares by its
	// ALPN (dataplane.AgentLinkALPN), not the agent link's own.
	ShareQUIC bool

	mu   sync.Mutex
	seed uint64
	k    uint64 // pairs made so far: each draws its own source
	udp  uint32 // UDP sockets made so far: each has its own address
	ls   map[string]*listener
}

// NewNet is an empty network; seed draws each stream's source.
func NewNet(seed uint64) *Net {
	return &Net{Router: &qsimnet.PerfectRouter{}, seed: seed, ls: map[string]*listener{}}
}

// ListenUDP is a UDP socket of its own address on n.
func (n *Net) ListenUDP() *qsimnet.SimConn {
	n.mu.Lock()
	n.udp++
	ip := net.IPv4(10, 0, 0, 0)
	binary.BigEndian.PutUint32(ip[12:], 10<<24|n.udp&0xffffff) // 10.x.y.z
	a := &net.UDPAddr{IP: ip, Port: 443}
	n.mu.Unlock()
	return n.ListenUDPAt(a)
}

// ListenUDPAt is a UDP socket at a on n.
func (n *Net) ListenUDPAt(a *net.UDPAddr) *qsimnet.SimConn {
	return qsimnet.NewSimConn(a, n.Router)
}

// Listen takes addr; a second Listen of a held addr fails.
func (n *Net) Listen(addr string) (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.ls[addr]; ok {
		return nil, &net.OpError{Op: "listen", Net: "sim", Err: errors.New("address already in use")}
	}
	l := &listener{n: n, addr: addr, accept: make(chan net.Conn), done: make(chan struct{}), conns: map[net.Conn]bool{}}
	n.ls[addr] = l
	return l, nil
}

// Dial is an http.Transport's DialContext on n.
func (n *Net) Dial(ctx context.Context, _, addr string) (net.Conn, error) {
	return n.DialVia(ctx, addr, nil)
}

// DialVia is Dial with wrap (nil: none) replacing the connection's two
// ends (the dialler's, the listener's) as a middlebox between them
// would: a test's fault layer.
func (n *Net) DialVia(ctx context.Context, addr string, wrap func(client, server net.Conn) (net.Conn, net.Conn)) (net.Conn, error) {
	n.mu.Lock()
	l := n.ls[addr]
	n.k++
	rng := rand.New(rand.NewPCG(n.seed, n.k)) // #nosec G404 -- a seeded simulation replays its faults; not security
	n.mu.Unlock()
	if l == nil {
		return nil, &net.OpError{Op: "dial", Net: "sim", Err: errors.New("connection refused")}
	}
	sn, a, b := simnet.Pair(rng, addr, simnet.Faults{})
	var cli, srv net.Conn = &flushed{a.(*simnet.End), sn}, &flushed{b.(*simnet.End), sn}
	if wrap != nil {
		cli, srv = wrap(cli, srv)
	}
	select {
	case l.accept <- srv:
		return cli, nil
	case <-l.done:
	case <-ctx.Done():
		_ = cli.Close()
		return nil, ctx.Err()
	}
	_ = cli.Close()
	return nil, &net.OpError{Op: "dial", Net: "sim", Err: errors.New("connection refused")}
}

// HTTPClient is an HTTP client whose connections are n's.
func (n *Net) HTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: n.Dial, DisableKeepAlives: true}}
}

// flushed is a simnet end whose writes are delivered at once.
type flushed struct {
	*simnet.End
	n *simnet.Net
}

func (f *flushed) Write(p []byte) (int, error) {
	k, err := f.End.Write(p)
	f.n.Flush()
	return k, err
}

// listener is a Net address's net.Listener; it remembers every
// connection it handed out (drop: a relay process's death).
type listener struct {
	n      *Net
	addr   string
	accept chan net.Conn
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	conns  map[net.Conn]bool
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		l.mu.Lock()
		l.conns[c] = true
		l.mu.Unlock()
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close frees the address; connections already accepted stay.
func (l *listener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.n.mu.Lock()
		if l.n.ls[l.addr] == l {
			delete(l.n.ls, l.addr)
		}
		l.n.mu.Unlock()
	})
	return nil
}

func (l *listener) Addr() net.Addr { return simAddr(l.addr) }

// drop closes every connection l accepted.
func (l *listener) drop() {
	l.mu.Lock()
	cs := l.conns
	l.conns = map[net.Conn]bool{}
	l.mu.Unlock()
	for c := range cs {
		_ = c.Close()
	}
}

// Drop closes every connection l (a Listen of a Net) accepted: a relay
// process's death.
func Drop(l net.Listener) { l.(*listener).drop() }

type simAddr string

func (a simAddr) Network() string { return "sim" }
func (a simAddr) String() string  { return string(a) }
