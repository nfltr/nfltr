// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// quicRelay is testRelay over HTTPS with the QUIC carriers on the same
// port's UDP (a relay's share port): carriers counted by how they came.
type quicRelay struct {
	rv        *Rendezvous
	cl        *Client
	tn        *tune // rv's and cl's: set before the first request
	q         *QUICCarriers
	quic      atomic.Int64 // carrier requests over QUIC
	tcp       atomic.Int64 // over the HTTPS stream
	slow      atomic.Int64 // ns each carrier request waits before its answer
	slowQUIC  atomic.Int64 // ns more for one over QUIC (a starved relay)
	dropQUIC  atomic.Bool  // a QUIC carrier request's session dies unanswered
	dropN     atomic.Int64 // the next dropN of them die unanswered
	inflight  atomic.Int64 // carrier requests waiting for their answer now
	maxIn     atomic.Int64 // the most at once
	ws        atomic.Int64 // WebSocket carrier requests
	takeovers atomic.Int64 // carrier requests asking a takeover (DrainHeader)
	strip     atomic.Bool  // a proxy answers the HTTPS stream's carrier 200, no switch
	stripWS   atomic.Bool  // and the WebSocket's
	refuse    atomic.Bool  // the relay refuses the carrier's version (notice update)
	cut       atomic.Bool  // every carrier request is cut before its answer (TestRapidCutsEndLoudly)
	oldStrip  atomic.Bool  // the HTTPS stream's carrier answered update (a relay before NoticeStripped behind a proxy that strips Upgrade); WebSocket served
	srv       *httptest.Server
	net       *memnettest.Net
	h         http.Handler

	// gate, set: a carrier request over QUIC waits until it is closed (an
	// event the test names, not a time)
	gate atomic.Pointer[chan struct{}]
}

// newQUICRelay serves the mailbox on HTTPS and, udp true, the QUIC
// carriers; udp false: a UDP socket on the port drops every datagram (a
// firewall that blocks UDP).
func newQUICRelay(t *testing.T, udp bool) *quicRelay { return newQUICRelayOn(t, udp, "127.0.0.1:443") }

// newQUICRelayOn is newQUICRelay listening on addr (port 0, udp false:
// on a kernel socket, for a netem-shaped loopback; else in memory).
func newQUICRelayOn(t *testing.T, udp bool, addr string) *quicRelay {
	return newQUICRelayWrap(t, udp, addr, nil)
}

// newQUICRelayWrap is newQUICRelayOn with the QUIC carriers' socket
// wrapped (nil: as it is).
func newQUICRelayWrap(t *testing.T, udp bool, addr string, wrap func(net.PacketConn) net.PacketConn) *quicRelay {
	t.Helper()
	return newQUICRelayID(t, udp, addr, wrap, nil)
}

// newQUICRelayID is newQUICRelayWrap whose answers prove identity key id
// (Prove; nil: none).
func newQUICRelayID(t *testing.T, udp bool, addr string, wrap func(net.PacketConn) net.PacketConn, id ed25519.PrivateKey) *quicRelay {
	t.Helper()
	if overWS {
		t.Skip("the carrier ladder (QUIC, the HTTPS stream, WebSocket): ANONSHARE_CARRIER=ws runs the suite over WebSocket alone")
	}
	// A relay notices a party gone while it waits (box full, nothing to
	// send) at its next ping: short here, so a test's carriers end with it.
	qr := &quicRelay{rv: NewRendezvous(DefaultLimits, nil), tn: &tune{ping: 200 * time.Millisecond}}
	qr.rv.tune = qr.tn
	qr.rv.Drain = true // the takeover's tests; TestRelayDrainOff the default
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := Kind(r.URL.Path[1:2])
		switch op := r.URL.Path[len("/s/v1/"):]; op {
		case "open":
			ServeOpen(w, r, qr.rv, kind, ipA)
		default: // a carrier's request, the claim's too
			if qr.cut.Load() {
				panic(http.ErrAbortHandler) // net/http cuts the request, no answer
			}
			if qr.refuse.Load() {
				WriteError(w, ErrUpdate)
				return
			}
			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				qr.ws.Add(1)
				if qr.stripWS.Load() {
					return // 200, the Upgrade stripped
				}
				if op == "claim" {
					ServeClaim(w, r, qr.rv, kind, ipB, nil)
					return
				}
				ServeCarrier(w, r, qr.rv.End(CarrierToken(r)))
				return
			}
			if r.TLS == nil {
				qr.quic.Add(1)
				select { // a starved relay's QUIC side; a party gone ends the wait
				case <-afterIn(time.Duration(qr.slowQUIC.Load())):
				case <-r.Context().Done():
					return
				}
				if g := qr.gate.Load(); g != nil {
					select {
					case <-*g:
					case <-r.Context().Done():
						return
					}
				}
				if qr.dropQUIC.Load() || qr.dropN.Add(-1) >= 0 {
					panic(http.ErrAbortHandler) // net/http closes the session, no answer
				}
			} else {
				qr.tcp.Add(1)
				if qr.strip.Load() {
					return // 200, the Upgrade stripped
				}
				if qr.oldStrip.Load() && op != "claim" { // no relay with a carrier claim is that old
					WriteError(w, ErrUpdate)
					return
				}
			}
			if strings.EqualFold(r.Header.Get(DrainHeader), drainTakeover) {
				qr.takeovers.Add(1)
			}
			n := qr.inflight.Add(1)
			for m := qr.maxIn.Load(); n > m && !qr.maxIn.CompareAndSwap(m, n); m = qr.maxIn.Load() {
			}
			sleepIn(time.Duration(qr.slow.Load()))
			qr.inflight.Add(-1)
			if op == "claim" {
				ServeClaim(w, r, qr.rv, kind, ipB, nil)
				return
			}
			ServeCarrier(w, r, qr.rv.End(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
		}
	})
	if strings.HasSuffix(addr, ":0") && !udp { // kernel sockets (TestPoolFloor under netem): HTTPS alone, no UDP port
		srv := httptest.NewUnstartedServer(Prove(id, h))
		srv.StartTLS()
		t.Cleanup(srv.Close)
		qr.srv, qr.h = srv, h
		qr.cl = &Client{HTTP: srv.Client(), Base: srv.URL, tune: qr.tn}
		return qr
	}
	sweepAtCleanup(t, qr.rv)
	// In memory (a synctest bubble's): HTTPS on qr.net at addr, the
	// carriers' QUIC on its UDP at the same address; each party's QUIC dial
	// from a socket of its own on qr.net.
	qr.net = memnettest.NewNet(1)
	ln, err := qr.net.Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(Prove(id, h))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	var pc net.PacketConn = qr.net.ListenUDPAt(ua)
	t.Cleanup(func() { _ = pc.Close() })
	if udp {
		if wrap != nil {
			pc = wrap(pc)
		}
		q, err := ListenQUIC(QUICConfig{PacketConn: pc, TLS: srv.TLS, Budget: quicBudgetOf(t)})
		if err != nil {
			t.Fatal(err)
		}
		qr.q = q
		qr.rv.QUIC = func() *QUICCarriers { return q } // a TCP carrier's keep charged to its pool
		go func() { _ = q.Serve(Prove(id, h)) }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = q.Close(ctx)
		})
	} // else: nothing reads the port's UDP (a firewall that drops it)
	qr.tn.udp = func() net.PacketConn { return qr.net.ListenUDP() }
	qr.srv, qr.h = srv, h
	qr.cl = &Client{HTTP: qr.httpClient(), Base: srv.URL, tune: qr.tn}
	return qr
}

// httpClient is an HTTPS client to qr over qr.net; each end of its
// connections is a memSock.
func (qr *quicRelay) httpClient() *http.Client {
	tr := qr.srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		return qr.net.DialVia(ctx, addr, func(c, s net.Conn) (net.Conn, net.Conn) {
			return &memSock{Conn: c}, &memSock{Conn: s, relay: true}
		})
	}
	return &http.Client{Transport: tr}
}

// listenUDP is a UDP socket of qr's host at port on qr.net (a relay's
// carriers on a port of their own).
func (qr *quicRelay) listenUDP(t *testing.T, port int) net.PacketConn {
	host, _, _ := net.SplitHostPort(qr.srv.Listener.Addr().String())
	pc := qr.net.ListenUDPAt(&net.UDPAddr{IP: net.ParseIP(host), Port: port})
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

// memSock is a qr.net stream end as a socket (syscall.Conn) whose stats
// a test's tune.stat says (relay: the relay's end); it has no fd.
type memSock struct {
	net.Conn
	relay bool
}

func (*memSock) SyscallConn() (syscall.RawConn, error) { return nil, errors.ErrUnsupported }

// shareConns runs a share's handshake through qr and returns both Conns
// and their mailboxes.
func shareConns(t *testing.T, ctx context.Context, cl *Client) (s, r *Session, smb, rmb *HTTPMailbox) {
	t.Helper()
	return shareConnsAt(t, ctx, cl, nil)
}

// shareConnsAt is shareConns with the Conns' clock now (nil: time.Now).
func shareConnsAt(t *testing.T, ctx context.Context, cl *Client, now func() time.Time) (s, r *Session, smb, rmb *HTTPMailbox) {
	t.Helper()
	s, r, smb, rmb, err := shareConnsErr(t, ctx, cl, now)
	if err != nil {
		t.Fatal(err)
	}
	return s, r, smb, rmb
}

// shareConnsErr is shareConnsAt's setup (open, claim, the handshake),
// its failure returned (a starved test's setupErr).
func shareConnsErr(t *testing.T, ctx context.Context, cl *Client, now func() time.Time) (s, r *Session, smb, rmb *HTTPMailbox, err error) {
	t.Helper()
	start := time.Now()
	if now != nil {
		start = now()
	}
	o, err := cl.Open(ctx, KindShare, 0)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("open: %w", err)
	}
	smb = o.Mailbox.(*HTTPMailbox)
	sm := smb // the named result is nil on a failed return
	t.Cleanup(func() { _ = sm.Close() })
	code, pw, _ := NewCode(numberOf(o))
	sd := NewSender(Secret{KindShare, o.SID, pw, FormWords}, start, now)
	sch := make(chan res, 1)
	go func() { c, err := sd.Exchange(ctx, smb); sch <- res{c, err} }()
	num, rpw, _ := ParseCode(code)
	ch := channelOf(num)
	rmb, sid, err := cl.ClaimChannel(ctx, ch)
	if err != nil {
		_ = smb.Close()
		<-sch
		return nil, nil, nil, nil, fmt.Errorf("claim: %w", err)
	}
	rm := rmb
	t.Cleanup(func() { _ = rm.Close() })
	rc, err := ReceiveSession(ctx, rmb, Secret{KindShare, sid, rpw, FormWords}, now)
	sr := <-sch
	if err != nil || sr.err != nil {
		return nil, nil, nil, nil, fmt.Errorf("handshake: receiver %v, sender %v", err, sr.err)
	}
	return sr.c, rc, smb, rmb, nil
}

// moveToQUIC breaks rmb's carrier, the HTTPS stream its claim came up on, so
// that both parties' are QUIC: the reconnect is raced.
func moveToQUIC(t *testing.T, ctx context.Context, rmb *HTTPMailbox) {
	t.Helper()
	c, err := rmb.carrier(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.kill()
	for ; err == nil && !c.quic; c, err = rmb.carrier(ctx) {
		sleepIn(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// transfer sends n numbered words from s and checks r gets each once,
// in order; mid runs (once) after half of them arrived.
func transfer(t *testing.T, ctx context.Context, s, r *Session, n int, mid func()) {
	t.Helper()
	errc := make(chan error, 1)
	go func() {
		body := bytes.Repeat([]byte{9}, 16<<10)
		for i := range n {
			binary.BigEndian.PutUint32(body, uint32(i)) // #nosec G115 -- a test's few words
			if err := s.SendWord(ctx, body); err != nil {
				errc <- err
				return
			}
		}
		errc <- nil
	}()
	for i := range n {
		b, err := r.RecvWord(ctx)
		if err != nil {
			t.Fatalf("word %d: %v", i, err)
		}
		if got := binary.BigEndian.Uint32(b); got != uint32(i) { // #nosec G115 -- a test's few words
			t.Fatalf("word %d arrived as %d: lost, duplicated or reordered", i, got)
		}
		if i == n/2 && mid != nil {
			mid()
		}
	}
	if err := <-errc; err != nil {
		t.Fatalf("send: %v", err)
	}
}

// TestQUICCarrier: to an https relay serving QUIC, both parties' carriers
// come up over QUIC (the race's winner where UDP passes), and a share runs
// on them.
func TestQUICCarrier(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		qr.tn.headStart = 5 * time.Second // QUIC's win, not its timing (a loaded machine's handshake can outlast 100 ms: TestRaceOneCarrier races)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, _, rmb := shareConns(t, ctx, qr.cl)
		moveToQUIC(t, ctx, rmb)
		transfer(t, ctx, s, r, 64, nil)
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q != 2 || tc != 1 {
			t.Fatalf("carriers: %d over QUIC, %d over TCP; want both parties' over QUIC, the claimer's once its claim's broke", q, tc)
		}
	})
}

// TestQUICCarrierIPv6: the carrier over QUIC to a relay on IPv6 alone (an
// IPv6-only network, App Review's NAT64: no IPv4 anywhere on the path).
func TestQUICCarrierIPv6(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelayOn(t, true, "[::1]:443")
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, _, rmb := shareConns(t, ctx, qr.cl)
		moveToQUIC(t, ctx, rmb)
		transfer(t, ctx, s, r, 16, nil)
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q != 2 || tc != 1 {
			t.Fatalf("carriers over IPv6: %d over QUIC, %d over TCP; want both over QUIC, one after its claim over TCP", q, tc)
		}
	})
}

// TestQUICCarrierOwnPort: a relay whose share carriers' UDP port is not
// its HTTPS port (the agent link's QUIC holds that one: nfltr-relay's
// anon.share.quic.listen) says it in open's and claim's answers, and both
// parties' carriers come up over QUIC there.
func TestQUICCarrierOwnPort(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)      // the HTTPS port's UDP drops every datagram
		qr.tn.headStart = 5 * time.Second // QUIC's win, not its timing
		pc := qr.listenUDP(t, 4443)
		q, err := ListenQUIC(QUICConfig{PacketConn: pc, TLS: qr.srv.TLS, Budget: quicBudgetOf(t)})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = q.Serve(qr.h) }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = q.Close(ctx)
		})
		qr.rv.QUICPort = pc.LocalAddr().(*net.UDPAddr).Port
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, _, rmb := shareConns(t, ctx, qr.cl)
		moveToQUIC(t, ctx, rmb)
		transfer(t, ctx, s, r, 16, nil)
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q != 2 || tc != 1 {
			t.Fatalf("carriers: %d over QUIC, %d over TCP; want both over QUIC on the port the relay named, one after its claim over TCP", q, tc)
		}
	})
}

// TestQUICBlockedFallsBack: with UDP blocked (datagrams dropped, no
// answer), each carrier comes up over the HTTPS stream after the head
// start, not after QUIC's dial bound.
func TestQUICBlockedFallsBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		start := time.Now()
		s, r, _, _ := shareConns(t, ctx, qr.cl)
		setup := time.Since(start)
		transfer(t, ctx, s, r, 16, nil)
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q != 0 || tc != 2 {
			t.Fatalf("carriers: %d over QUIC, %d over TCP; want both over TCP", q, tc)
		}
		if setup > quicDialBound {
			t.Fatalf("the share took %v to set up with UDP blocked: the carrier waited for QUIC's bound (%v), not its head start (%v)", setup, quicDialBound, QUICHeadStart)
		}
	})
}

// TestCarrierSwitchQUICToTCP: the relay's QUIC goes away mid-transfer
// (UDP cut): both carriers come back over TCP and every record arrives
// once, in order (spec/AnonCarrier.tla InOrder). The relay drains, so the
// switch resumes the hop (spec/CarrierResume.tla): nothing was lost, and
// it is not counted as a reconnect (the Conn rewinds for none).
func TestCarrierSwitchQUICToTCP(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s, r, smb, _ := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 256, func() {
			cctx, ccancel := context.WithTimeout(ctx, 100*time.Millisecond)
			defer ccancel()
			_ = qr.q.Close(cctx) // the connections cut, the listener gone
		})
		if qr.tcp.Load() < 2 {
			t.Fatalf("%d carriers over TCP after QUIC went away, want both parties'", qr.tcp.Load())
		}
		if n, _ := smb.Reconnects(); n != 0 {
			t.Fatalf("the sender's resumed switch to TCP counted %d reconnects, want none", n)
		}
	})
}

// dropFirst drops the first n datagrams from each source (a QUIC Initial
// lost, then its first retransmit).
type dropFirst struct {
	net.PacketConn
	n    int
	mu   sync.Mutex
	seen map[string]int
}

func (d *dropFirst) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, err := d.PacketConn.ReadFrom(p)
		if err != nil {
			return n, a, err
		}
		d.mu.Lock()
		k := d.seen[a.String()]
		d.seen[a.String()] = k + 1
		d.mu.Unlock()
		if k >= d.n {
			return n, a, err
		}
	}
}

// gateUDP drops every packet until open: QUIC comes up (a spare) only
// once a test lets it.
type gateUDP struct {
	net.PacketConn
	open atomic.Bool
}

func (g *gateUDP) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, err := g.PacketConn.ReadFrom(p)
		if err != nil || g.open.Load() {
			return n, a, err
		}
	}
}

// countUDP drops every datagram and counts the sources it saw (a QUIC
// dial's own socket each).
type countUDP struct {
	net.PacketConn
	mu   sync.Mutex
	srcs map[string]bool
}

func (c *countUDP) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		_, a, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return 0, a, err
		}
		c.mu.Lock()
		c.srcs[a.String()] = true
		c.mu.Unlock()
	}
}

func (c *countUDP) n() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.srcs)
}

// TestSpareRetriesBounded: with UDP blocked for the whole share each party
// dials QUIC again at most quicRetries times beside its TCP carrier, then
// stops (spec/AnonCarrier.tla SpareDial: tries < MaxSpares), and the share
// flows on TCP meanwhile (FallbackFree).
func TestSpareRetriesBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cu := &countUDP{srcs: map[string]bool{}}
		qr := newQUICRelayWrap(t, true, "127.0.0.1:443", func(pc net.PacketConn) net.PacketConn {
			cu.PacketConn = pc
			return cu
		})
		qr.tn.quicRetry = 10 * time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		s, r, smb, rmb := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 16, nil)
		by := time.Now().Add(time.Duration(quicRetries+2) * (quicDialBound + time.Second))
		for smb.retrying.Load() || rmb.retrying.Load() {
			if time.Now().After(by) {
				t.Fatalf("the spare retries still run after %v (%d QUIC dials seen)", time.Duration(quicRetries+2)*(quicDialBound+time.Second), cu.n())
			}
			transfer(t, ctx, s, r, 1, nil) // the TCP carriers flow meanwhile
			time.Sleep(100 * time.Millisecond)
		}
		if n, most := cu.n(), 1+quicRetries; n > most || n < quicRetries {
			t.Fatalf("%d QUIC dials with UDP blocked, want %d..%d (the sender's race and its %d retries)", n, quicRetries, most, quicRetries)
		}
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q != 0 || tc != 2 {
			t.Fatalf("carriers: %d over QUIC, %d over TCP; want both over TCP, opened once", q, tc)
		}
	})
}

// TestNoUpgradeInHandshake: a QUIC session up after TCP won waits for the
// first REC: the handshake's frames are not records, a switch would lose
// one with nothing to resend it (relaytest TestAnonShareManyPairs). The
// relay drops every QUIC packet until both carriers are TCP (a QUIC win
// would prove nothing), then lets the sender's spare up (the claimer's
// carrier came with its claim, unraced); the handshake crosses with it waiting. A switch is a carrier's state, not a QUIC
// request: a race's QUIC request the relay refused (TCP switched first)
// counted as one and failed this test 1 run in 100 on a loaded VM.
func TestNoUpgradeInHandshake(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		gate := &gateUDP{}
		qr := newQUICRelayWrap(t, true, "127.0.0.1:443", func(pc net.PacketConn) net.PacketConn {
			gate.PacketConn = pc
			return gate
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		o, err := qr.cl.Open(ctx, KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		snd := o.Mailbox.(*HTTPMailbox)
		defer snd.Close()
		rcv, err := qr.cl.ClaimSID(ctx, o.SID)
		if err != nil {
			t.Fatal(err)
		}
		defer rcv.Close()
		for _, mb := range []*HTTPMailbox{snd, rcv} {
			if _, err := mb.carrier(ctx); err != nil {
				t.Fatal(err)
			}
		}
		gate.open.Store(true)
		for by := time.Now().Add(2 * quicDialBound); !snd.hasSpare(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(by) {
				t.Fatalf("no spare QUIC session within %v of the gate's opening", 2*quicDialBound)
			}
		}
		for i, st := range []struct {
			from, to *HTTPMailbox
			f        Frame
		}{ // the handshake, each frame read with the spare waiting
			{rcv, snd, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
			{snd, rcv, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
			{rcv, snd, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
			{snd, rcv, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
		} {
			if err := st.from.Send(ctx, st.f); err != nil {
				t.Fatal(i, err)
			}
			rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
			_, err := st.to.Recv(rctx)
			rcancel()
			if err != nil {
				t.Fatalf("%s lost: %v", st.f.Kind, err)
			}
		}
		for _, mb := range []*HTTPMailbox{snd, rcv} {
			c, err := mb.carrier(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if c.quic || mb == snd && !mb.hasSpare() {
				t.Fatalf("a carrier switched to QUIC before a REC (on QUIC %v, spare left %v; %d QUIC requests)", c.quic, mb.hasSpare(), qr.quic.Load())
			}
		}
		if n := qr.quic.Load(); n != 0 {
			t.Fatalf("%d QUIC carrier requests before a REC: a takeover's", n)
		}
	})
}

// TestRaceOneCarrier: with QUIC and TCP both up at once (no head start),
// one carrier per race takes the end. To a relay that does not drain, the
// loser never asks for it: never two carrier requests of a race before
// the relay (spec/AnonCarrier.tla both-win); a QUIC session up after TCP
// won asks later, once the TCP carrier ended (offerSpare). To a relay that
// drains (rdrain) both may ask, named by the race (RaceHeader): the relay
// switches the first and refuses the other, so the carrier the party took
// is never superseded by its race's other side (no reconnect).
func TestRaceOneCarrier(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		qr.tn.headStart = -1                         // none
		qr.slow.Store(int64(100 * time.Millisecond)) // both racers' requests would be in before either's answer
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, drain := range []bool{false, true} {
			for i := range 8 {
				o, err := qr.cl.Open(ctx, KindShare, 0)
				if err != nil {
					t.Fatal(err)
				}
				mb := o.Mailbox.(*HTTPMailbox)
				mb.rdrain = drain // before its first carrier
				c, err := mb.carrier(ctx)
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(150 * time.Millisecond) // a loser's request would have arrived
				gen, _ := mb.Reconnects()
				dead := false
				select {
				case <-c.dead:
					dead = true
				default:
				}
				_ = mb.Close()
				if n := qr.maxIn.Load(); !drain && n != 1 {
					t.Fatalf("dial %d: the relay held %d carrier requests of one race at once, want 1", i, n)
				}
				if gen != 0 || dead {
					t.Fatalf("dial %d (drain %v): the race's other side took the end (%d reconnects, carrier dead %v)", i, drain, gen, dead)
				}
			}
		}
	})
}

// TestQUICCarrierRefusal: the relay's refusal over QUIC is its answer (no
// fallback to TCP asking again): a token the relay does not know.
func TestQUICCarrierRefusal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		qr.tn.headStart = 5 * time.Second // QUIC carries the refusal, whatever the machine's load
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		mb := qr.cl.mailbox(KindShare, "no-such-token", 0, true)
		defer mb.Close()
		if _, err := mb.Recv(ctx); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("a wrong token over QUIC: %v, want ErrUsedOrWrong", err)
		}
		if qr.tcp.Load() != 0 {
			t.Fatalf("%d requests over TCP after QUIC's refusal, want none", qr.tcp.Load())
		}
	})
}

// TestQUICCarrierMemory (a measurement, NFLTR_MEASURE=1): the heap 200 idle
// QUIC carriers hold, both ends in this process (the relay's share is at
// most the whole); a stalled share holds at most relayMaxWindow more at
// the relay.
func TestQUICCarrierMemory(t *testing.T) {
	t.Parallel()
	if os.Getenv("NFLTR_MEASURE") == "" {
		t.Skip("a measurement: NFLTR_MEASURE=1")
	}
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		lim := DefaultLimits
		lim.PerHour = 10_000
		qr.rv = NewRendezvous(lim, nil) // the handler reads qr.rv per request
		qr.rv.Drain = true
		qr.rv.tune = qr.tn
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		heap := func() uint64 {
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			return m.HeapInuse
		}
		const n = 200
		before := heap()
		for range n {
			o, err := qr.cl.Open(ctx, KindShare, 0)
			if err != nil {
				t.Fatal(err)
			}
			mb := o.Mailbox.(*HTTPMailbox)
			if _, err := mb.carrier(ctx); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mb.Close() })
		}
		time.Sleep(time.Second)
		after := heap()
		t.Logf("%d idle QUIC carriers: %d KiB of heap each, client and relay together (%d over QUIC)", n, (after-before)/n>>10, qr.quic.Load())
	})
}

// runTakeover: a share's raw frames both ways across a QUIC takeover of
// both parties' TCP carriers, each spare's request answered after slow. A
// run without the takeover (QUIC won the race, or the spares never took
// over) or whose setup outran setupBound proves nothing either way: it is
// run again on a fresh share (conclusive: at most starvedTries, then the
// test fails).
func runTakeover(t *testing.T, slow time.Duration) {
	conclusive(t, func() error { return takeoverOnce(t, slow) })
}

// takeoverOnce is one runTakeover attempt: nil once the frames crossed the
// takeover, else errProvesNothing and why; a lost, reordered or late
// frame fails t.
func takeoverOnce(t *testing.T, slow time.Duration) error {
	qr := newQUICRelayWrap(t, true, "127.0.0.1:443", func(pc net.PacketConn) net.PacketConn {
		return &dropFirst{PacketConn: pc, n: 2, seen: map[string]int{}}
	})
	snd, rcv, err := starvedPair(t, qr)
	if err != nil {
		return err
	}
	defer snd.Close()
	defer rcv.Close()
	if qr.tcp.Load() == 0 {
		return fmt.Errorf("%w: QUIC won with its first packets lost", errProvesNothing)
	}
	// a bound against a hang only: under -race the 3000 records each way
	// take 30 s on a busy laptop, past 60 s on a loaded 16-CPU runner,
	// minutes at nice 19 beside every other CPU busy
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	qr.slowQUIC.Store(int64(slow)) // the race is over: only the spares' requests wait
	pumpRecs(t, ctx, snd, rcv)
	sc, _ := snd.carrier(ctx)
	rc, _ := rcv.carrier(ctx)
	if sc == nil || rc == nil || !sc.quic || !rc.quic {
		return fmt.Errorf("%w: no takeover (%d carriers over QUIC, %d over TCP)", errProvesNothing, qr.quic.Load(), qr.tcp.Load())
	}
	return nil
}

// starvedPair is a pair share's two mailboxes on qr, both carriers up and the
// handshake's frames through, within setupBound (setupErr past it).
func starvedPair(t *testing.T, qr *quicRelay) (snd, rcv *HTTPMailbox, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupBound)
	defer cancel()
	o, err := qr.cl.Open(ctx, KindPair, 0)
	if err != nil {
		return nil, nil, setupErr(ctx, fmt.Errorf("open: %w", err))
	}
	snd = o.Mailbox.(*HTTPMailbox)
	if rcv, err = qr.cl.ClaimSID(ctx, o.SID); err != nil {
		_ = snd.Close()
		return nil, nil, setupErr(ctx, fmt.Errorf("claim: %w", err))
	}
	for _, mb := range []*HTTPMailbox{snd, rcv} {
		if _, err = mb.carrier(ctx); err != nil {
			break
		}
	}
	if err == nil {
		err = rawHandshake(ctx, snd, rcv)
	}
	if err != nil {
		_ = snd.Close()
		_ = rcv.Close()
		return nil, nil, setupErr(ctx, err)
	}
	return snd, rcv, nil
}

// rawHandshake runs a pair's handshake frames between snd and rcv (the
// relay forwards no REC before it).
func rawHandshake(ctx context.Context, snd, rcv *HTTPMailbox) error {
	for _, st := range []struct {
		from, to *HTTPMailbox
		f        Frame
	}{
		{rcv, snd, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
		{snd, rcv, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
		{rcv, snd, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
		{snd, rcv, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
	} {
		if err := st.from.Send(ctx, st.f); err != nil {
			return fmt.Errorf("handshake: %w", err)
		}
		if _, err := st.to.Recv(ctx); err != nil {
			return fmt.Errorf("handshake: %w", err)
		}
	}
	return nil
}

// pumpRaw runs a pair's handshake frames, then afterHandshake, then
// pumpRecs.
func pumpRaw(t *testing.T, ctx context.Context, snd, rcv *HTTPMailbox, afterHandshake func()) {
	t.Helper()
	if err := rawHandshake(ctx, snd, rcv); err != nil {
		t.Fatal(err)
	}
	afterHandshake()
	pumpRecs(t, ctx, snd, rcv)
}

// pumpRecs runs 3000 numbered RECs each way between snd and rcv: each must
// arrive once, in order; ctx's end names how far each way got.
func pumpRecs(t *testing.T, ctx context.Context, snd, rcv *HTTPMailbox) {
	t.Helper()
	if err := pumpRecsErr(ctx, snd, rcv); err != nil {
		t.Fatal(err)
	}
}

// pumpRecsErr is pumpRecs returning the first error of its RECs.
func pumpRecsErr(ctx context.Context, snd, rcv *HTTPMailbox) error {
	const n = 3000 // MaxFrame each, 6 s each way: the spare comes within quicDialBound
	errs := make(chan error, 4)
	for _, p := range [][2]*HTTPMailbox{{snd, rcv}, {rcv, snd}} {
		from, to := p[0], p[1]
		way := "sender to receiver"
		if from == rcv {
			way = "receiver to sender"
		}
		go func() {
			for i := range n {
				b := binary.BigEndian.AppendUint32(make([]byte, 0, MaxFrame), uint32(i)) // #nosec G115 -- i < n
				if err := from.Send(ctx, Frame{Kind: FrameWord, Body: append(b, make([]byte, MaxFrame-4)...)}); err != nil {
					errs <- fmt.Errorf("%s: send %d of %d: %w", way, i, n, err)
					return
				}
				sleepIn(2 * time.Millisecond)
			}
			errs <- nil
		}()
		go func() {
			for i := range n {
				f, err := to.Recv(ctx)
				if err != nil {
					errs <- fmt.Errorf("%s: receive %d of %d: %w", way, i, n, err)
					return
				}
				if f.Kind != FrameWord || len(f.Body) < 4 || binary.BigEndian.Uint32(f.Body) != uint32(i) { // #nosec G115 -- i < n
					errs <- errors.New(way + ": frame " + strconv.Itoa(i) + " lost or out of order")
					return
				}
			}
			errs <- nil
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			return err
		}
	}
	return nil
}

// holdDrain calls hold before writing the party's DRAIN notice.
type holdDrain struct {
	io.ReadWriteCloser
	hold func()
}

func (h holdDrain) Write(b []byte) (int, error) {
	if len(b) == frameHeader+1 && b[0] == kindByte[FrameNotice] && Notice(b[4]) == NoticeDrain {
		h.hold()
	}
	return h.ReadWriteCloser.Write(b)
}

// TestNoTakeoverWithoutDrain: to a relay that does not drain carriers (the
// default, Rendezvous.Drain off; a relay older than "drain") a party never
// takes a carrier over: TCP won the race, the QUIC session that came up
// after it is closed unasked (offerSpare), so no carrier request goes over
// QUIC, no carrier is cut for one, and the raw frames both ways arrive
// once, in order, on the TCP carriers. The takeover's frame loss
// (TestTakeoverDrains starved) needs a takeover: none happens here. On a
// starved machine a silence bound may still cut a carrier: unresumed on
// this relay, it ends the raw pair with errHopGap (counted), never a
// frame lost, duplicated or reordered (the hop resumes only
// where the relay drains; a Conn resends what such a cut loses).
func TestNoTakeoverWithoutDrain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conclusive(t, func() error { return noTakeoverOnce(t) })
	})
}

// noTakeoverOnce is one TestNoTakeoverWithoutDrain attempt: nil once the
// frames crossed with the spare refused, errProvesNothing when QUIC won
// the race (no spare to refuse) or the setup outran setupBound.
func noTakeoverOnce(t *testing.T) error {
	qr := newQUICRelayWrap(t, true, "127.0.0.1:443", func(pc net.PacketConn) net.PacketConn {
		return &dropFirst{PacketConn: pc, n: 2, seen: map[string]int{}}
	})
	qr.rv.Drain = false
	snd, rcv, err := starvedPair(t, qr)
	if err != nil {
		return err
	}
	defer snd.Close()
	defer rcv.Close()
	if snd.rdrain || rcv.rdrain {
		t.Fatalf("the relay said drain (sender %v, receiver %v), want neither", snd.rdrain, rcv.rdrain)
	}
	if qr.tcp.Load() == 0 {
		return fmt.Errorf("%w: QUIC won with its first packets lost, no spare to refuse", errProvesNothing)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute) // a bound against a hang only (starved)
	defer cancel()
	if err := pumpRecsErr(ctx, snd, rcv); err != nil {
		gs, _ := snd.Reconnects()
		gr, _ := rcv.Reconnects()
		if !errors.Is(err, errHopGap) || gs+gr == 0 {
			t.Fatalf("%v (reconnects: sender %d, receiver %d), want every frame or errHopGap after a counted cut", err, gs, gr)
		}
		if q := qr.quic.Load(); q != 0 {
			t.Fatalf("%d carrier requests over QUIC to a relay that does not drain: a takeover was asked", q)
		}
		t.Logf("loud: an unresumed cut (reconnects: sender %d, receiver %d) ended the raw pair with errHopGap", gs, gr)
		return nil
	}
	for _, mb := range []*HTTPMailbox{snd, rcv} {
		c, _ := mb.carrier(ctx)
		if g, _ := mb.Reconnects(); g != 0 || c == nil || c.quic || mb.hasSpare() {
			t.Fatalf("%d reconnects, on QUIC %v, spare kept %v: want none, the TCP carrier, no spare", g, c != nil && c.quic, mb.hasSpare())
		}
	}
	if q := qr.quic.Load(); q != 0 {
		t.Fatalf("%d carrier requests over QUIC to a relay that does not drain: a takeover was asked", q)
	}
	return nil
}

// TestRelayDrainOff: a relay by default (Rendezvous.Drain off) says no
// "drain" in open's and claim's answers, so neither party takes a carrier
// over (no spare QUIC session asks for the end) and the share still goes
// over QUIC, every record once and in order.
func TestRelayDrainOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		qr.tn.headStart = 5 * time.Second // QUIC's win, not its timing
		qr.rv.Drain = false               // NewRendezvous's default
		if NewRendezvous(DefaultLimits, nil).Drain {
			t.Fatal("NewRendezvous drains carriers by default, want off")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, smb, rmb := shareConns(t, ctx, qr.cl)
		if smb.rdrain || rmb.rdrain {
			t.Fatalf("the relay said drain (sender %v, receiver %v), want neither", smb.rdrain, rmb.rdrain)
		}
		transfer(t, ctx, s, r, 16, nil)
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q != 1 || tc != 1 {
			t.Fatalf("carriers: %d over QUIC, %d over TCP; want the sender's over QUIC and the claim's over TCP", q, tc)
		}
		if g, _ := smb.Reconnects(); g != 0 {
			t.Fatalf("the sender's carrier was taken over %d times, want 0", g)
		}
	})
}

// TestDialedKeepsTheLadder: a Client's Dialed hears each carrier dial and
// leaves the ladder as it is (QUIC; nfltr's receiver watched its carrier
// with Dial before, which held it to the HTTPS stream).
func TestDialedKeepsTheLadder(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		qr.tn.headStart = 5 * time.Second // QUIC's win, not its timing
		var ok, failed atomic.Int64
		qr.cl.Dialed = func(broke bool, err error) {
			if err == nil {
				ok.Add(1)
			} else {
				failed.Add(1)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, _, rmb := shareConns(t, ctx, qr.cl)
		moveToQUIC(t, ctx, rmb)
		transfer(t, ctx, s, r, 16, nil)
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q != 2 || tc != 1 {
			t.Fatalf("carriers: %d over QUIC, %d over TCP; want both over QUIC, one after its claim over TCP", q, tc)
		}
		if ok.Load() != 3 || failed.Load() != 0 {
			t.Fatalf("Dialed heard %d dials up, %d failed; want 3 up (each party's, the claimer's twice), 0 failed", ok.Load(), failed.Load())
		}
	})
}

// TestToHomeWhileQUICDials: a chained carrier broke and the mailbox moves
// its next carriers to the code's relay (toHome) while a leftover QUIC
// dial of the last race (or the spare loop) still reads the Client it
// dials: no data race (-race; make ci's race run saw the field written
// under the dial), and the next carriers dial home.
func TestToHomeWhileQUICDials(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tn := &tune{udp: func() net.PacketConn { return memnettest.NewNet(1).ListenUDP() }} // nothing answers
		a, h := &Client{Base: "https://127.0.0.1:1", tune: tn}, &Client{Base: "https://127.0.0.1:2", tune: tn}
		m := a.mailbox(KindShare, "tok", 0, false)
		defer m.cancel()
		m.home = h
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() { defer close(done); _, _, _, _ = m.quicSession(ctx) }()
		if !m.toHome() {
			t.Fatal("a chained mailbox did not move home")
		}
		<-done
		if m.client() != h || m.toHome() {
			t.Fatal("after the move the carriers dial the code's relay, once")
		}
	})
}
