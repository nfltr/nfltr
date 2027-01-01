// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/dgram"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/quic-go"
)

// udpEcho is a udp target that echoes each datagram and records, per
// payload, how often it came and from which source.
type udpEcho struct {
	pc   net.PacketConn
	addr string // its address
	mu   sync.Mutex
	n    map[string]int
	by   map[string]bool // sources seen
}

func newUDPEcho(t *testing.T) *udpEcho {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return newUDPEchoOn(t, pc, pc.LocalAddr().String())
}

// newUDPEchoOn is newUDPEcho on pc, at addr.
func newUDPEchoOn(t *testing.T, pc net.PacketConn, addr string) *udpEcho {
	t.Helper()
	t.Cleanup(func() { _ = pc.Close() })
	e := &udpEcho{pc: pc, addr: addr, n: map[string]int{}, by: map[string]bool{}}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.n[string(buf[:n])]++
			e.by[from.String()] = true
			e.mu.Unlock()
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return e
}

func (e *udpEcho) got(p string) int { e.mu.Lock(); defer e.mu.Unlock(); return e.n[p] }

func (e *udpEcho) sources() int { e.mu.Lock(); defer e.mu.Unlock(); return len(e.by) }

// countDirect counts the datagrams an association took from its direct
// path.
type countDirect struct {
	dgram.Direct
	in atomic.Int64
}

func (c *countDirect) OnDatagram(f func([]byte)) {
	c.Direct.OnDatagram(func(p []byte) { c.in.Add(1); f(p) })
}

// roundTrip sends p on f and waits for its echo.
func roundTrip(t *testing.T, f *dgram.Conn, p string) {
	t.Helper()
	_ = stalltest.SetReadDeadline(f, 5*time.Second)
	if _, err := f.Write([]byte(p)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	n, err := f.Read(buf)
	if err != nil || string(buf[:n]) != p {
		t.Fatalf("echo of %.20q: %.20q %v", p, buf[:n], err)
	}
}

// TestDatagramDirectMovesAndFallsBack: a udp service's association asks
// for direct paths; one flow's datagrams go relayed, then direct (QUIC
// datagrams, both ways) once the session moved, a datagram too large for
// a packet spills to the stream, and after the direct connection dies
// they go relayed again: every datagram reaches the target once (no
// duplicate: nothing was in flight at a move, so nothing lost) and from
// one agent socket throughout.
func TestDatagramDirectMovesAndFallsBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newDirectRigOf(t, DirectOn, agentservices.UDP, memEchoTarget, rigMem)
		r.dial = r.host.dialer(t)
		r.l.targets.services.dial = r.dial
		sock, err := r.host.listenPort(7) // memEchoTarget's port
		if err != nil {
			t.Fatal(err)
		}
		target := newUDPEchoOn(t, sock, memEchoTarget)
		ds, tc := r.handshake(t)
		cl := dgram.NewClient(tc, dgram.Config{})
		defer cl.Close() //nolint:errcheck
		cd := &countDirect{Direct: ds.Datagrams()}
		cl.SetDirect(cd)
		f, err := cl.Dial(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, f, "relayed-0")
		roundTrip(t, f, "relayed-1")

		events := make(chan PathEvent, 16)
		if err := ds.Run(tc.ConnectionState(), "web", "web", r.svc, DirectOn, pathSink(events)); err != nil {
			t.Fatal(err)
		}
		waitPath(t, events, PathDirect)
		for i := range 50 {
			roundTrip(t, f, fmt.Sprintf("direct-%d", i))
		}
		st := cl.Stats()
		if st.Direct < 50 || cd.in.Load() < 50 {
			t.Fatalf("on the direct path: %d sent, %d taken direct; want 50 each (stats %+v)", st.Direct, cd.in.Load(), st)
		}
		big := string(make([]byte, 4000)) // past one packet: the stream carries it
		roundTrip(t, f, big)
		if s := cl.Stats(); s.Spills != 1 {
			t.Fatalf("spills %d, want 1", s.Spills)
		}

		p := r.d.pair("web", "web")
		p.mu.Lock()
		_ = p.q.CloseWithError(0, "the direct path dies")
		p.mu.Unlock()
		if e := waitPath(t, events, PathRelayed); e.Reason != ReasonDirectLost {
			t.Fatalf("fallback reason %q", e.Reason)
		}
		direct := cl.Stats().Direct
		for i := range 5 {
			roundTrip(t, f, fmt.Sprintf("back-%d", i))
		}
		if d := cl.Stats().Direct; d != direct {
			t.Fatalf("%d datagrams direct after the fallback", d-direct)
		}

		for _, w := range []string{"relayed-0", "direct-0", "direct-49", big, "back-4"} {
			if n := target.got(w); n != 1 {
				t.Fatalf("the target got %.12q %d times, want once", w, n)
			}
		}
		if n := target.sources(); n != 1 {
			t.Fatalf("the target saw %d sources: one flow is one agent socket across moves", n)
		}
	})
}

// dgUnit is an agent's direct path for one association, no client path
// layer: a session's server end on a direct stream (a quiclink session of
// a real connection with datagrams), the association's server with its
// direct datagrams, its client over a pipe, and the client's raw stream
// for frames: what a client sends, under any tag, at any time.
type dgUnit struct {
	c       *pathswitch.Conn
	sd      *sessionDatagrams
	client  *dgram.Client
	streams []*quiclink.Session // the client's ends, the first the session's
	srv     *dgram.Server
	q       *quic.Conn // the client's end of the connection
	target  *udpEcho
}

func newDGUnit(t *testing.T) *dgUnit {
	t.Helper()
	h := newMemHost()
	pc := h.listen(t)
	tr := &quic.Transport{Conn: h.listen(t)}
	t.Cleanup(func() { _ = tr.Close() })
	o := newTestOrg(t)
	srvTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{o.machine(t, "web", nil, time.Hour, false)},
		NextProtos: []string{quiclink.ALPNEndAck}}
	a, err := quiclink.New(quiclink.Config{PacketConn: pc, TLS: srvTLS, Datagrams: true, Liveness: link.LivenessFast,
		ServedPeer: func(*quic.Conn) (string, error) { return "laptop", nil }})
	if err != nil {
		t.Fatal(err)
	}
	u := &dgUnit{}
	b, err := quiclink.New(quiclink.Config{Datagrams: true, Liveness: link.LivenessFast,
		Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
			q, err := tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pc.port}, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, // #nosec G402 -- a test's own pair
				NextProtos: []string{quiclink.ALPNEndAck}}, qc)
			u.q = q
			return q, err
		}})
	if err != nil {
		t.Fatal(err)
	}
	acc := make(chan *quiclink.Session, 2)
	go func() { _ = a.Serve(func(_ string, _ []byte, s peerlink.Session) { acc <- s.(*quiclink.Session) }) }()
	echo := h.listen(t)
	u.target = newUDPEchoOn(t, echo, echo.addr())
	var served []*quiclink.Session
	for range 2 {
		s, err := b.Open(t.Context(), "web", nil)
		if err != nil {
			t.Fatal(err)
		}
		u.streams = append(u.streams, s.(*quiclink.Session))
		served = append(served, <-acc)
	}
	first := pathStream{Conn: served[0]}
	u.c = pathswitch.Server(first, PathDirect, pathswitch.Config{Detach: time.Second}) // an unanswered ABORT keeps the stream this long
	u.sd = &sessionDatagrams{c: u.c}
	u.sd.take(first, served[0], nil)
	// the second: a stream of the connection the session is not on (one
	// it left, another session's), its receiver this session's
	u.sd.take(pathStream{Conn: served[1]}, served[1], nil)
	session, assoc := net.Pipe()
	dial := h.dialer(t)
	srv := dgram.NewServer(assoc, dgram.Config{}, func() (net.Conn, error) { return dial(t.Context(), "udp", u.target.addr) })
	srv.SetDirect(u.sd)
	u.srv = srv
	u.client = dgram.NewClient(session, dgram.Config{})
	t.Cleanup(func() {
		_ = u.client.Close()
		_ = srv.Close()
		u.c.Abort()
		for _, s := range append(u.streams, served...) {
			_ = s.Reset()
		}
		ended, cancelEnded := stalltest.WithTimeout(context.Background(), 5*time.Second)
		defer cancelEnded()
		select {
		case <-u.c.Done():
		case <-ended.Done():
			t.Error("the session's path layer did not end")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = b.Drain(ctx)
		_ = a.Drain(ctx)
	})
	return u
}

// flow opens a flow (relayed, its O) and returns its id.
func (u *dgUnit) flow(t *testing.T) uint64 {
	t.Helper()
	f, err := u.client.Dial(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("open")) // its reply comes direct, to no one
	if !u.reaches("open", 5*time.Second) {
		t.Fatal("the flow's open did not reach the target")
	}
	return uint64(u.client.Stats().Flows)
}

// send sends p for flow id direct on the client's stream i (its tag).
func (u *dgUnit) send(t *testing.T, i int, id uint64, p string) {
	t.Helper()
	if err := u.streams[i].SendDatagram(append(binary.AppendUvarint(nil, id), p...)); err != nil {
		t.Fatal(err)
	}
}

// reaches: the target gets p within d.
func (u *dgUnit) reaches(p string, d time.Duration) bool {
	for end := stalltest.NewDeadline(d); !end.Passed(); pause(time.Millisecond) {
		if u.target.got(p) > 0 {
			return true
		}
	}
	return false
}

// TestAPathTestIsNoDatagramOfAService: the client's test of its direct path
// (carries) hears the agent, and what it sends reaches no session: the udp
// service of the connection's first session, whose stream's id is 0, gets
// nothing, and counts no drop.
func TestAPathTestIsNoDatagramOfAService(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		u := newDGUnit(t)
		id := u.flow(t)
		u.send(t, 0, id, "before")
		if !u.reaches("before", 5*time.Second) {
			t.Fatal("a direct datagram did not reach the target")
		}
		was := u.srv.Stats()
		for range 10 {
			if !carries(u.q) {
				t.Fatal("a live path does not carry")
			}
		}
		pause(time.Second)
		if st := u.srv.Stats(); st != was {
			t.Errorf("the service counted the path's test: %+v, was %+v", st, was)
		}
		u.send(t, 0, id, "after")
		if !u.reaches("after", 5*time.Second) {
			t.Fatal("no datagram reaches the target after the path's test")
		}
		u.target.mu.Lock()
		defer u.target.mu.Unlock()
		if len(u.target.n) != 3 { // open, before, after
			t.Errorf("the target got %v, want open, before and after", u.target.n)
		}
	})
}

// TestDatagramRevokeOnDirect (the model's direct-ignores-assoc, as a Go
// mutant: client/agent/testdata/direct_dgram_mutants.txt): once the
// agent reset the session (a revocation: its organisation's change, the
// nf1 address no longer served), no direct frame reaches the target,
// though the association's cleanup has not run yet and the direct stream
// still stands (its ABORT unanswered): the acceptance rule checks the
// session per frame.
func TestDatagramRevokeOnDirect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		u := newDGUnit(t)
		id := u.flow(t)
		u.send(t, 0, id, "before")
		if !u.reaches("before", 5*time.Second) {
			t.Fatal("a direct frame of an open flow did not reach the target")
		}
		u.c.Abort() // the revocation's reset; the association still runs
		u.send(t, 0, id, "after")
		if u.reaches("after", 300*time.Millisecond) {
			t.Fatal("a direct frame reached the target after the session's reset")
		}
	})
}
