// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package anonrelaytest is the relay's /s share mailbox for tests of nfltr
// send / receive and the app's binding: relay-core's Rendezvous behind the
// relay's routes (open and claim as JSON, the frames on one carrier per
// party: anonshare.ServeCarrier), on loopback TLS (New).
//
// NewSim is the same relay with no socket and no real clock, for a test
// inside a testing/synctest bubble: make a Net (NewNet) in the bubble,
// start relays on it by name (NewSim(t, net, "r1.sim", lim, nil)), and
// give each party an anonshare.Client{HTTP: relay.Client(), Base:
// relay.URL}. Streams are link/simnet pairs delivered as written; every
// fault knob (Busy, DropOpens, ...) and Restart and Die work as
// on New's relay; a party's dial through Net.DialVia puts the test's
// middlebox between it and the relay (relay-core's share simulation,
// core/anonshare/sim_test.go).
package anonrelaytest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/quic-go"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaychain"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// Relay is the relay's /s mailbox over relay-core's real Rendezvous.
type Relay struct {
	RV   *anonshare.Rendezvous // Restart replaces it
	Srv  *httptest.Server      // nil on a Net (NewSim)
	Host string
	URL  string // a client's Base: "https://"+Host, or NewSim's "http://"+Host
	Pin  string // the certificate's SHA-256, for PinRelay
	// ID is the relay's identity key: it proves it on each connection
	// (anonshare.Prove), and List pins it (relaylist.Relay.Pin).
	ID ed25519.PrivateKey
	// Opened gets the bytes each OPEN declared.
	Opened func(bytes int64)
	// DropOpens drops every OPEN's connection unanswered (a relay that
	// takes no new share).
	DropOpens atomic.Bool
	// Busy answers every claim with the relay's busy refusal.
	Busy atomic.Bool
	// NotHere answers every OPEN with anonshare.ErrNotHere (a relay that
	// does not carry the share: not its Plus tier).
	NotHere atomic.Bool
	// Paused answers every OPEN with anonshare.ErrPaused (notice 21): a
	// relay that refuses the open itself. The paused relay of today opens
	// a free share for signalling only: RV.SetFreeRelayPaused.
	Paused atomic.Bool
	// Seen gets every request the relay serves (set before the first).
	Seen func(*http.Request)
	// Rate > 0 paces what each carrier opened from then on writes to its
	// party at that many bytes a second (a relay slower than loopback: a
	// share outlasts a direct path's set-up).
	Rate atomic.Int64
	// Hold, set before the first request, holds what the carriers write to
	// their parties while it is on: a network that is up with nothing
	// behind it.
	Hold *Gate
	// CutClaim n > 0 cuts the next claim's connection at its nth write (the
	// first is the switch, the second the claim's answer, then the pairing's
	// frames): those bytes are lost and the connection is gone. The one
	// after it is whole.
	CutClaim atomic.Int64

	lim   anonshare.Limits
	now   func() time.Time
	conns map[net.Conn]bool // the carriers' (hijacked: Srv no longer tracks them)
	gen   int               // Restarts so far
	mu    sync.Mutex
	inner *httptest.Server                 // the plain carrier
	chain atomic.Pointer[relaychain.Chain] // Chain's: the relay's chain claim and chained carriers
	// hijacked (a test's) runs as a carrier's connection is hijacked,
	// before Restart can see it.
	hijacked func()
	// how the relay is reached and dies: loopback TLS (newOn) or a Net
	// (NewSim)
	client    *http.Client
	dialInner func(context.Context) (net.Conn, error)
	drop      func()          // closes every connection but the hijacked ones
	stop      func()          // the listener and its connections go
	net       *memnettest.Net // NewSim's
}

// New starts the relay on loopback TLS with the real clock; Pin trusts it
// (anoncli.PinRelay).
func New(t *testing.T, lim anonshare.Limits) *Relay { return NewAt(t, lim, nil) }

// NewAt is New with the Rendezvous's clock now (nil: time.Now): a test
// moves it past the relay's timers (anonshare.Abandon) without waiting.
func NewAt(t *testing.T, lim anonshare.Limits, now func() time.Time) *Relay {
	return newOn(t, lim, now, "")
}

// NewV6 is New listening on [::1] only: a share's path to it is IPv6
// (an IPv6-only network, as some phones have).
func NewV6(t *testing.T, lim anonshare.Limits) *Relay { return newOn(t, lim, nil, "[::1]:0") }

// NewOn is New listening on listen (host:port): the NAT64 lab's relay on
// its IPv4-only network (anoncli/nat64lab).
func NewOn(t *testing.T, lim anonshare.Limits, listen string) *Relay {
	return newOn(t, lim, nil, listen)
}

// newOn starts the relay's TLS listener on listen ("": httptest's
// 127.0.0.1).
func newOn(t *testing.T, lim anonshare.Limits, now func() time.Time, listen string) *Relay {
	_, id, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &Relay{RV: anonshare.NewRendezvous(lim, now), lim: lim, now: now, conns: map[net.Conn]bool{}, ID: id}
	f.Srv = httptest.NewUnstartedServer(anonshare.Prove(id, http.HandlerFunc(f.serve))) // Seen gets no proof request
	if listen != "" {
		l, err := net.Listen("tcp", listen)
		if err != nil {
			t.Fatalf("relay on %s: %v", listen, err)
		}
		_ = f.Srv.Listener.Close()
		f.Srv.Listener = l
	}
	f.Srv.StartTLS()
	t.Cleanup(f.Srv.Close)
	f.inner = httptest.NewServer(http.HandlerFunc(f.serveCarrier))
	t.Cleanup(f.inner.Close)
	f.Host = strings.TrimPrefix(f.Srv.URL, "https://")
	f.URL = f.Srv.URL
	f.Pin = relaytrust.Fingerprint(f.Srv.Certificate().Raw)
	f.client = f.Srv.Client()
	f.dialInner = func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", f.inner.Listener.Addr().String())
	}
	f.drop = func() { f.Srv.CloseClientConnections(); f.inner.CloseClientConnections() }
	f.stop = func() { f.Srv.CloseClientConnections(); f.Srv.Close() }
	return f
}

// List is a relay list naming this relay as id (code_relay_digits 2) with
// its identity key pinned, for anoncli.UseList: a share code names its
// relay by the list's id.
func (f *Relay) List(id int) relaylist.List {
	return relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(24 * time.Hour), CodeRelayDigits: 2,
		Relays: []relaylist.Relay{{ID: id, URL: f.URL, Region: "test", Weight: 1, Pin: f.IDPin()}}}
}

// Client is an HTTP client that reaches the relay (Base: URL).
func (f *Relay) Client() *http.Client { return f.client }

// IDPin is the relay's identity key pin (relaylist.Relay.Pin).
func (f *Relay) IDPin() string { return relaylist.PinOf(f.ID.Public().(ed25519.PublicKey)) }

var ip = netip.MustParseAddr("127.0.0.1")

// Restart is the relay process dying and coming back at the same address:
// every share it held is gone (relays store nothing) and every connection
// to it breaks, its carriers too. Its configuration stays (the nf1
// hosts its boxes bind, the pass verifier, the carrier settings), as a
// restarted process reads the same config.
func (f *Relay) Restart() {
	f.mu.Lock()
	old := f.RV
	f.RV = anonshare.NewRendezvous(f.lim, f.now)
	f.RV.QUICPort, f.RV.Drain, f.RV.QUIC, f.RV.Passes, f.RV.NF1Hosts, f.RV.OnUnbind, f.RV.OnBind, f.RV.OnRelayed, f.RV.OnReport = old.QUICPort, old.Drain, old.QUIC, old.Passes, old.NF1Hosts, old.OnUnbind, old.OnBind, old.OnRelayed, old.OnReport
	f.gen++
	f.mu.Unlock()
	f.dropAll()
}

// dropAll closes every connection to the relay, its carriers too.
func (f *Relay) dropAll() {
	f.mu.Lock()
	for c := range f.conns {
		_ = c.Close()
	}
	f.conns = map[net.Conn]bool{}
	f.mu.Unlock()
	f.drop()
}

func (f *Relay) rv() *anonshare.Rendezvous {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.RV
}

// tracked hands the carrier's hijacked connection to f.conns (Restart
// closes it); one hijacked after a Restart past gen (the relay it was
// served by is gone) is closed at once.
type tracked struct {
	http.ResponseWriter
	f   *Relay
	gen int
}

// at is the relay as it is now: its Rendezvous and generation.
func (f *Relay) at() (*anonshare.Rendezvous, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.RV, f.gen
}

func (t tracked) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(t.ResponseWriter).Hijack()
	t.f.mu.Lock()
	h := t.f.hijacked
	t.f.mu.Unlock()
	if err == nil && h != nil {
		h()
	}
	if err == nil {
		t.f.mu.Lock()
		if t.gen == t.f.gen {
			t.f.conns[c] = true
		} else {
			_ = c.Close()
		}
		t.f.mu.Unlock()
		if t.f.Hold != nil {
			c = Held{c, t.f.Hold}
			brw = bufio.NewReadWriter(brw.Reader, bufio.NewWriter(c))
		}
		if r := t.f.Rate.Load(); r > 0 {
			p := &paced{Conn: c, rate: r, t0: time.Now()}
			c, brw = p, bufio.NewReadWriter(brw.Reader, bufio.NewWriter(p))
		}
	}
	return c, brw, err
}

// Gate holds the writes of the connections behind it (Held) while it is on.
type Gate struct {
	mu   sync.Mutex
	open chan struct{} // while on: closed when it goes off
}

// Set turns the gate on (writes wait) or off (they go out, in order).
func (g *Gate) Set(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if on && g.open == nil {
		g.open = make(chan struct{})
	} else if !on && g.open != nil {
		close(g.open)
		g.open = nil
	}
}

// Held is a connection whose writes wait while G is on.
type Held struct {
	net.Conn
	G *Gate
}

// Write waits until G is off, then writes b.
func (h Held) Write(b []byte) (int, error) {
	h.G.mu.Lock()
	open := h.G.open
	h.G.mu.Unlock()
	if open != nil {
		<-open
	}
	return h.Conn.Write(b)
}

// cutWriter hands out a connection that is cut at its nth write (CutClaim).
type cutWriter struct {
	http.ResponseWriter
	n int64
}

func (w cutWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	cc := &cutConn{Conn: c}
	cc.left.Store(w.n)
	return cc, bufio.NewReadWriter(brw.Reader, bufio.NewWriter(cc)), nil
}

type cutConn struct {
	net.Conn
	left atomic.Int64
}

func (c *cutConn) Write(b []byte) (int, error) {
	if c.left.Add(-1) == 0 {
		_ = c.Conn.Close()
		return len(b), nil // the network took them: the relay learns of the cut later
	}
	return c.Conn.Write(b)
}

// paced is a carrier's connection whose writes go out at rate bytes a
// second on average.
type paced struct {
	net.Conn
	rate int64
	t0   time.Time
	sent int64
}

func (p *paced) Write(b []byte) (n int, err error) {
	for len(b) > 0 {
		k := min(len(b), 16<<10)
		m, err := p.Conn.Write(b[:k])
		n, p.sent, b = n+m, p.sent+int64(m), b[k:]
		if err != nil {
			return n, err
		}
		time.Sleep(time.Until(p.t0.Add(time.Duration(p.sent * int64(time.Second) / p.rate))))
	}
	return n, nil
}

func (f *Relay) serve(w http.ResponseWriter, r *http.Request) {
	if f.Seen != nil {
		f.Seen(r)
	}
	// CORS as the relay server's /s route answers a page: any origin, no
	// credentials (the browser receiver).
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	switch r.URL.Path {
	case "/p/v1/open": // a pairing's (anonshare.KindPair)
		anonshare.ServeOpen(w, r, f.rv(), anonshare.KindPair, ip)
	case "/p/v1/claim":
		rv, gen := f.at()
		anonshare.ServeClaim(tracked{w, f, gen}, r, rv, anonshare.KindPair, ip, nil)
	case "/s/v1/open":
		if f.DropOpens.Load() {
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = c.Close()
			}
			return
		}
		if f.Opened != nil {
			var in struct {
				Bytes int64 `json:"bytes"`
			}
			b, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
			_ = json.Unmarshal(b, &in)
			f.Opened(in.Bytes)
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		if f.NotHere.Load() {
			anonshare.WriteError(w, anonshare.ErrNotHere)
			return
		}
		if f.Paused.Load() {
			anonshare.WriteError(w, anonshare.ErrPaused)
			return
		}
		anonshare.ServeOpen(w, r, f.rv(), anonshare.KindShare, ip)
	case "/s/v1/claim":
		if f.Busy.Load() {
			anonshare.RefuseClaim(w, r, anonshare.ErrBusy)
			return
		}
		rv, gen := f.at()
		if n := f.CutClaim.Swap(0); n > 0 {
			w = cutWriter{w, n}
		}
		anonshare.ServeClaim(tracked{w, f, gen}, r, rv, anonshare.KindShare, ip, nil)
	case "/s/v1/chain":
		ch := f.chain.Load()
		if ch == nil { // a relay without chaining: anonshare.ErrNoChain
			http.NotFound(w, r)
			return
		}
		_, gen := f.at()
		ch.ServeClaim(tracked{w, f, gen}, r, ip, nil)
	case "/s/v1/carrier", "/p/v1/carrier":
		tok := anonshare.CarrierToken(r)
		if ch := f.chain.Load(); ch != nil && strings.Contains(tok, ".") { // a chained claim's carrier (relaychain)
			ch.ServeCarrier(w, r)
			return
		}
		f.serveCarrier(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *Relay) serveCarrier(w http.ResponseWriter, r *http.Request) {
	rv, gen := f.at()
	anonshare.ServeCarrier(tracked{w, f, gen}, r, rv.End(anonshare.CarrierToken(r)))
}

// Chain makes rs (by their ids in list) a chaining fleet over loopback
// UDP (NewSim's relays: their Net's UDP), as relay-core's
// relaychain runs in the relay server: each claims a
// code of another through it (anonshare.Client.ClaimVia). list must name
// each relay of rs by its id, pinned to its identity key (IDPin). A relay
// left out answers no chain claim (anonshare.ErrNoChain). Chaining keeps
// the Rendezvous each relay has now: call it before any Restart.
func Chain(t *testing.T, list func() relaylist.List, rs map[int]*Relay) {
	t.Helper()
	addrs := map[int]string{}
	pcs := map[int]net.PacketConn{}
	dials := map[int]func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error){}
	for id, f := range rs {
		var pc net.PacketConn
		var err error
		if f.net != nil {
			pc, dials[id] = f.chainSocket(t)
		} else if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		pcs[id], addrs[id] = pc, pc.LocalAddr().String()
	}
	for id, f := range rs {
		ch, err := relaychain.New(relaychain.Config{Self: id, Key: f.ID, List: list, RV: f.rv(), PacketConn: pcs[id],
			Addr: func(x relaylist.Relay) string { return addrs[x.ID] }, DialQUIC: dials[id]})
		if err != nil {
			t.Fatal(err)
		}
		f.chain.Store(ch)
		go func() { _ = ch.Serve() }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = ch.Drain(ctx)
			_ = pcs[id].Close()
		})
	}
}

// Die is the relay process dying mid-share: its HTTPS and every chain leg
// it carries are cut at once (Chain's legs: none without it).
func (f *Relay) Die() {
	f.stop()
	if ch := f.chain.Load(); ch != nil {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = ch.Drain(ctx)
	}
}
