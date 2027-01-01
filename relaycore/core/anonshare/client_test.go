// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"

	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// testRelay serves the mailbox as the relay's HTTP route does: open and
// claim as JSON, the carrier through ServeCarrier.
func testRelay(t *testing.T, lim Limits) (*Rendezvous, *Client) {
	t.Helper()
	return testRelayAt(t, lim, nil)
}

func testRelayAt(t *testing.T, lim Limits, now func() time.Time) (*Rendezvous, *Client) {
	t.Helper()
	rv := NewRendezvous(lim, now)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := Kind(r.URL.Path[1:2])
		switch op := r.URL.Path[len("/s/v1/"):]; op {
		case "open":
			ServeOpen(w, r, rv, kind, ipA)
		case "claim":
			countCarrier(rv)
			ServeClaim(w, r, rv, kind, ipB, nil)
		default:
			countCarrier(rv)
			ServeCarrier(w, r, rv.End(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
		}
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return rv, &Client{HTTP: srv.Client(), Base: srv.URL}
}

// carriers counts the carriers each testRelay or carrierRelay served (*Rendezvous ->
// *atomic.Int64).
var carriers sync.Map

func countCarrier(rv *Rendezvous) {
	n, _ := carriers.LoadOrStore(rv, new(atomic.Int64))
	n.(*atomic.Int64).Add(1)
}

func carriersOf(rv *Rendezvous) int64 {
	n, _ := carriers.LoadOrStore(rv, new(atomic.Int64))
	return n.(*atomic.Int64).Load()
}

// open and claim a pair session over HTTP; both ends closed at cleanup.
func pairOverHTTP(t *testing.T, cl *Client) (snd, rcv *HTTPMailbox) {
	t.Helper()
	ctx := context.Background()
	o, err := cl.Open(ctx, KindPair, 0)
	if err != nil {
		t.Fatal(err)
	}
	snd = o.Mailbox.(*HTTPMailbox)
	t.Cleanup(func() { snd.Close() })
	if rcv, err = cl.ClaimSID(ctx, o.SID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rcv.Close() })
	confirm(t, snd, rcv)
	return snd, rcv
}

// TestClientBackpressure: with nobody reading, the relay takes no more than
// the box holds, and the sender's Send blocks; the reader then gets every
// frame in order.
func TestClientBackpressure(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl, _ := carrierRelay(t, Limits{Cap: 1 << 30, DayBytes: 1 << 30, PerHour: 10, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30})
		snd, rcv := pairOverHTTP(t, cl)
		const n = 400 // 25 MiB: more than any loopback socket buffers
		sent := make(chan int, 1)
		go func() {
			i := 0
			for ; i < n; i++ {
				body := bytes.Repeat([]byte{byte(i)}, MaxFrame)
				if snd.Send(context.Background(), Frame{FrameWord, body}) != nil {
					break
				}
			}
			sent <- i
		}()
		sleepIn(500 * time.Millisecond)
		if got := rv.Queued(); got > Window*MaxFrame {
			t.Fatalf("the relay holds %d bytes with nobody reading; the box holds %d records", got, Window)
		}
		select {
		case i := <-sent:
			t.Fatalf("the sender finished %d frames with nobody reading", i)
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for i := 0; i < n; i++ {
			f, err := rcv.Recv(ctx)
			if err != nil || f.Kind != FrameWord || len(f.Body) != MaxFrame || f.Body[0] != byte(i) {
				t.Fatalf("frame %d: %v %d %v", i, f.Kind, len(f.Body), err)
			}
		}
		if i := <-sent; i != n {
			t.Fatalf("sent %d of %d", i, n)
		}
	})
}

// TestClientEndReasons: the relay's END and refusals reach the client as
// the package's errors (each names the next step).
func TestClientEndReasons(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl := memRelay(t, Limits{Cap: MaxFrame, DayBytes: 1 << 30, PerHour: 10, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		snd, rcv := pairOverHTTP(t, cl)
		body := make([]byte, MaxFrame)
		// The stream is asynchronous: the relay's refusal ends the carrier, and
		// the first Send after the sender's reader took its END reports it
		// (the relay reads and drops what comes meanwhile, lingerClose: a fixed number
		// of Sends can all land before that on a loaded machine); ctx bounds a
		// hang.
		var err error
		for err == nil {
			err = snd.Send(ctx, Frame{FrameWord, body})
		}
		if !errors.Is(err, ErrBudget) {
			t.Fatalf("over the cap: %v, want ErrBudget", err)
		}
		if _, err := snd.Recv(ctx); !errors.Is(err, ErrBudget) {
			t.Fatalf("sender's receive stream after the cap: %v, want ErrBudget", err)
		}
		if err := snd.Send(ctx, Frame{FrameWord, body}); !errors.Is(err, ErrBudget) {
			t.Fatalf("a Send after the END: %v, want ErrBudget", err)
		}
		// the cut drops what the receiver has not read yet (FreedAtEnd): the
		// frame before it arrives only if the relay had already passed it on
		f, err := rcv.Recv(ctx)
		if err == nil && f.Kind == FrameWord {
			f, err = rcv.Recv(ctx)
		}
		if !errors.Is(err, ErrBudget) || err.Error() != (Limits{Cap: MaxFrame}).cutErr().Error() {
			t.Fatalf("receiver after the cap: %v, want the cap's sentence", err)
		}
		if err := rcv.Send(ctx, Frame{"BOGUS", nil}); !errors.Is(err, ErrFrame) {
			t.Fatalf("unknown kind: %v", err)
		}
		if _, _, err := cl.ClaimChannel(ctx, 5); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("claim of a free channel: %v", err)
		}
		forged := &Client{HTTP: cl.HTTP, Base: cl.Base}
		if _, err := forged.mailbox(KindPair, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 0, true).Recv(ctx); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("unknown session's token: %v", err)
		}
		if rv.End("x") != nil || rv.End("") != nil {
			t.Fatal("End took a malformed token")
		}
	})
}

// TestTokenScope: a token is its end's only, the receiver's exists only
// once claimed, and none outlives the box.
func TestTokenScope(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	o, err := r.Open(KindPair, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r.End(o.Token) != o.Mailbox {
		t.Fatal("sender's token refused")
	}
	b := []byte(o.Token)
	b[len(b)-1] ^= 1
	if r.End(string(b)) != nil {
		t.Fatal("a changed token was taken")
	}
	rv, err := r.ClaimSID(o.SID, ipB)
	if err != nil {
		t.Fatal(err)
	}
	if r.End(rv.Token()) != rv || rv.Token() == o.Token {
		t.Fatal("receiver's token refused after the claim, or the sender's")
	}
	clk.add(Claimed + time.Minute)
	r.Sweep()
	if r.End(o.Token) != nil || r.End(rv.Token()) != nil {
		t.Fatal("a token outlived its box")
	}
}

// TestCarrierRefusesFrames: the relay ends a carrier that sends a kind
// parties never send with END frame.
func TestCarrierRefusesFrames(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl := memRelay(t, DefaultLimits)
		for name, tc := range map[string]struct {
			body []byte
			want error
		}{
			"unknown kind": {[]byte{7, 0, 0, 0}, errFrame},
			"END":          {[]byte{5, 0, 0, 0}, errFrame},
			"NOTICE":       {[]byte{6, 0, 0, 0}, errFrame},
		} {
			o, err := cl.Open(context.Background(), KindPair, 0)
			if err != nil {
				t.Fatal(err)
			}
			rwc := rawCarrier(t, cl, o.Mailbox.(*HTTPMailbox).tok, CarrierProto)
			_, _ = rwc.Write(tc.body)
			f, err := ReadFrame(rwc)
			for err == nil && f.Kind == FrameNotice {
				f, err = ReadFrame(rwc)
			}
			got := err
			if err == nil && f.Kind == FrameEnd {
				got = endOf(f.Body)
			}
			if !errors.Is(got, tc.want) {
				t.Errorf("%s: %v %v, want %v", name, f.Kind, got, tc.want)
			}
			_ = rwc.Close()
			o.Mailbox.(*HTTPMailbox).Close()
		}
	})
}

// rawCarrier opens a carrier with Upgrade proto by hand.
func rawCarrier(t *testing.T, cl *Client, tok, proto string) io.ReadWriteCloser {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, cl.url(KindPair, "carrier"), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", proto)
	resp, err := cl.carrierHTTP().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("carrier: HTTP %d, %v", resp.StatusCode, statusErr(resp))
	}
	return resp.Body.(io.ReadWriteCloser)
}

// TestCarrierVersionRefused (gate 5, carrier half): a carrier of another
// version is refused before the switch with notice update; the client's
// error says to update.
func TestCarrierVersionRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl := memRelay(t, DefaultLimits)
		o, err := cl.Open(context.Background(), KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Mailbox.(*HTTPMailbox).Close()
		for _, tok := range []string{o.Mailbox.(*HTTPMailbox).tok, "unknown"} { // the version is refused before the token is read
			for _, proto := range []string{"nfltr-share/2", "websocket", ""} {
				req, _ := http.NewRequest(http.MethodGet, cl.url(KindPair, "carrier"), nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				if proto != "" {
					req.Header.Set("Connection", "Upgrade")
					req.Header.Set("Upgrade", proto)
				}
				resp, err := cl.carrierHTTP().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				got := statusErr(resp)
				resp.Body.Close()
				want := ErrUpdate
				if proto == "" { // no Upgrade at all: a proxy stripped it, not an old client
					want = errUpgradeStripped
				}
				if !errors.Is(got, want) {
					t.Errorf("Upgrade %q: HTTP %d %v, want %v", proto, resp.StatusCode, got, want)
				}
			}
		}
	})
}

// TestCarrierSupersedes: a party that reconnects while the relay still
// holds its old carrier takes the end; the old one is closed.
func TestCarrierSupersedes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl, _ := carrierRelay(t, DefaultLimits)
		o, err := cl.Open(context.Background(), KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Mailbox.(*HTTPMailbox).Close()
		tok := o.Mailbox.(*HTTPMailbox).tok
		old := rawCarrier(t, cl, tok, CarrierProto)
		defer old.Close()
		done := make(chan error, 1)
		go func() { _, err := io.Copy(io.Discard, old); done <- err }()
		// The new carrier switches only once the old one is gone.
		req, _ := http.NewRequest(http.MethodGet, cl.url(KindPair, "carrier"), nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", CarrierProto)
		go func() {
			if resp, err := cl.carrierHTTP().Do(req); err == nil {
				resp.Body.Close()
			}
		}()
		select {
		case <-done:
		case <-afterIn(5 * time.Second):
			t.Fatal("the old carrier stayed open; the new one waits for it")
		}
	})
}

// TestCarrierSenderGoneWhileHeld (finding: a sender that leaves while the
// relay holds its upload went unnoticed): with the receiver not reading,
// the relay reads nothing more from the sender; the sender's process goes
// away; the relay's idle ping fails on the dead carrier, so the end is
// detached and the share closes as the peer gone after Abandon (mutant
// no-ping: it stays attached and open). The sender leaves only once a
// write on its carrier has waited 500 ms, the relay no longer reading it
// (its box full, it waits for room): a full box alone may be passing
// while the receiver's carrier still takes frames, and a sender closed
// while the relay reads on detaches with its EOF, no ping needed (make ci
// 1986e90, a loaded VM: no-ping missed).
func TestCarrierSenderGoneWhileHeld(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var writing sync.Map // tok: *atomic.Int64, when its carrier's write in progress began (UnixNano; 0: none)
		tn := &tune{
			// pings short, but the receiver's (it reads nothing; its own pings
			// keep its carrier) 3-ping bound past a loaded machine's stalls
			ping: time.Second,
			fault: func(tok string, rwc io.ReadWriteCloser, _ bool) io.ReadWriteCloser {
				w, _ := writing.LoadOrStore(tok, new(atomic.Int64))
				return writeSince{rwc, w.(*atomic.Int64)}
			},
		}
		clk := newClock()
		rv, cl, _ := carrierRelayAt(t, DefaultLimits, clk.now)
		rv.tune, cl.tune = tn, tn
		snd, rcv := pairOverHTTP(t, cl)
		go func() {
			for snd.Send(context.Background(), Frame{FrameWord, make([]byte, MaxFrame)}) == nil {
			}
		}()
		for start := time.Now(); rv.Queued() < Window*MaxFrame; sleepIn(10 * time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				t.Fatal("the relay's box never filled")
			}
		}
		w, _ := writing.LoadOrStore(snd.tok, new(atomic.Int64))
		held := func() bool { // the relay reads nothing more from the sender
			since := w.(*atomic.Int64).Load()
			return since != 0 && time.Since(time.Unix(0, since)) >= 500*time.Millisecond
		}
		for start := time.Now(); !held(); sleepIn(10 * time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				t.Fatal("no write of the sender's waited 500 ms in 10 s: the relay never stopped reading it")
			}
		}
		e := rv.End(snd.tok)
		attached := func() bool {
			rv.mu.Lock()
			defer rv.mu.Unlock()
			return e.b.att[e.me] > 0
		}
		snd.Close() // the sender's process is gone; its upload is held
		for start := time.Now(); attached(); sleepIn(50 * time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				t.Fatal("the sender's end still attached 10 s after it left: no ping failed on the closed carrier")
			}
		}
		for i := 0; i < int(Abandon/time.Second)+2; i++ {
			clk.add(time.Second)
			rv.Sweep()
		}
		if n := rv.Len(); n != 0 {
			t.Fatalf("the relay holds %d sessions a minute after the sender left, want 0", n)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var err error
		for err == nil {
			_, err = rcv.Recv(ctx)
		}
		if !errors.Is(err, ErrPeerGone) {
			t.Fatalf("receiver: %v, want the peer gone (no ping: the sender stays attached, and the close is the held record's no progress)", err)
		}
	})
}

// writeSince keeps in since when its carrier's write in progress began
// (UnixNano; 0 while none is).
type writeSince struct {
	io.ReadWriteCloser
	since *atomic.Int64
}

func (c writeSince) Write(p []byte) (int, error) {
	c.since.Store(time.Now().UnixNano())
	defer c.since.Store(0)
	return c.ReadWriteCloser.Write(p)
}

// TestIdleCarrierKeptByPartyPings: the relay closes a
// carrier that sends it nothing for 3 pings; a party that is alive but
// has nothing to send (and reads nothing) keeps its carrier with its own
// pings: idle for 10 pings, neither party reconnected, a frame then still
// flows (mutant no-party-ping: the relay cuts both after 3). Meanwhile
// each party's Heard is never over a ping old: the relay's pings are
// heard, which tells a caller that this end still reaches it. In a synctest
// bubble over in-memory pipes: a loaded machine's stall is no silence.
func TestIdleCarrierKeptByPartyPings(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv := NewRendezvous(DefaultLimits, nil)
		ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path[len("/s/v1/"):] {
			case "open":
				ServeOpen(w, r, rv, KindPair, ipA)
			case "claim":
				ServeClaim(w, r, rv, KindPair, ipB, nil)
			default:
				ServeCarrier(w, r, rv.End(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
			}
		})}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
		tr := &http.Transport{DialContext: ln.dial, DisableKeepAlives: true}
		cl := &Client{Base: "http://relay", Dial: DialUpgrade, HTTP: &http.Client{Transport: tr}}
		ctx := context.Background()
		o, err := cl.Open(ctx, KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		snd := o.Mailbox.(*HTTPMailbox)
		defer snd.Close()
		rcv, err := cl.ClaimSID(ctx, o.SID)
		if err != nil {
			t.Fatal(err)
		}
		defer rcv.Close()
		confirm(t, snd, rcv)
		for range int(10 * PingEvery / time.Second) { // idle, and each second the relay was heard within a ping (Heard)
			sleepIn(time.Second)
			for _, mb := range []*HTTPMailbox{snd, rcv} {
				if d := time.Since(mb.Heard()); d < 0 || d > PingEvery+time.Second {
					t.Fatalf("an idle party last heard the relay %v ago, want within a ping (%v)", d, PingEvery)
				}
			}
		}
		for _, mb := range []*HTTPMailbox{snd, rcv} {
			if n, _ := mb.Reconnects(); n != 0 {
				t.Fatalf("an idle party's carrier reopened %d times: the relay took it as silent", n)
			}
		}
		if err := snd.Send(ctx, Frame{FrameWord, []byte("after the idle")}); err != nil {
			t.Fatal(err)
		}
		if f, err := rcv.Recv(ctx); err != nil || string(f.Body) != "after the idle" {
			t.Fatalf("recv after the idle: %v %q", err, f.Body)
		}
	})
}

// countListener counts the connections it accepted not yet closed.
type countListener struct {
	net.Listener
	open *atomic.Int64
}

func (l *countListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.open.Add(1)
	return &countConn{Conn: c, open: l.open}, nil
}

type countConn struct {
	net.Conn
	open *atomic.Int64
	once sync.Once
}

func (c *countConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

// carrierRelay is testRelay over in-memory pipes for a synctest bubble:
// the relay's HTTP route, every party's carrier through ServeCarrier.
func carrierRelay(t *testing.T, lim Limits) (*Rendezvous, *Client, *atomic.Int64) {
	t.Helper()
	return carrierRelayAt(t, lim, nil)
}

// carrierRelayAt is carrierRelay on the relay's clock now (nil: time.Now).
func carrierRelayAt(t *testing.T, lim Limits, now func() time.Time) (*Rendezvous, *Client, *atomic.Int64) {
	t.Helper()
	ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	return carrierRelayOn(t, lim, now, ln, ln.dial)
}

// carrierRelayOn is carrierRelayAt on another in-memory network's ln.
func carrierRelayOn(t *testing.T, lim Limits, now func() time.Time, ln net.Listener, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*Rendezvous, *Client, *atomic.Int64) {
	t.Helper()
	rv := NewRendezvous(lim, now)
	sweepAtCleanup(t, rv)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := Kind(r.URL.Path[1:2])
		switch r.URL.Path[len("/s/v1/"):] {
		case "open":
			ServeOpen(w, r, rv, kind, ipA)
		case "claim":
			countCarrier(rv)
			ServeClaim(w, r, rv, kind, ipB, nil)
		default:
			countCarrier(rv)
			ServeCarrier(w, r, rv.End(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
		}
	})}
	open := new(atomic.Int64)
	go func() { _ = srv.Serve(&countListener{Listener: ln, open: open}) }()
	t.Cleanup(func() { _ = srv.Close() })
	tr := &http.Transport{DialContext: dial, DisableKeepAlives: true}
	return rv, &Client{Base: "http://relay", Dial: DialUpgrade, HTTP: &http.Client{Transport: tr}}, open
}

// memRelay is testRelay in memory for a synctest bubble: carrierRelay
// whose client dials its own carriers (the suite's under
// ANONSHARE_CARRIER=ws).
func memRelay(t *testing.T, lim Limits) (*Rendezvous, *Client) {
	t.Helper()
	return memRelayAt(t, lim, nil)
}

// memRelayAt is memRelay on the relay's clock now (nil: time.Now).
func memRelayAt(t *testing.T, lim Limits, now func() time.Time) (*Rendezvous, *Client) {
	t.Helper()
	rv, cl, _ := carrierRelayAt(t, lim, now)
	cl.Dial = nil
	return rv, cl
}

// pipeServe serves h over in-memory pipes for a synctest bubble (a write
// waits for the peer's read, as on a full socket buffer); its client
// dials it at http://relay.
func pipeServe(t *testing.T, h http.Handler) *http.Client {
	t.Helper()
	ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &http.Client{Transport: &http.Transport{DialContext: ln.dial, DisableKeepAlives: true}}
}

// memServe is an httptest server of h on memnettest for a synctest bubble,
// started by start (Start, StartTLS); its Client dials it there, as a
// Transport whose DialContext is n.Dial does.
func memServe(t *testing.T, h http.Handler, start func(*httptest.Server)) (*httptest.Server, *memnettest.Net) {
	t.Helper()
	n := memnettest.NewNet(1)
	ln, err := n.Listen("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	_ = srv.Listener.Close()
	srv.Listener = ln
	start(srv)
	t.Cleanup(srv.Close)
	srv.Client().Transport.(*http.Transport).DialContext = n.Dial
	return srv, n
}

// pipeListener is an in-memory listener (net.Pipe) for a synctest bubble.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	c, s := net.Pipe()
	select {
	case l.conns <- s:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TestBackpressuredReaderNoProgress (PIPE): a receiver whose stream is
// full (the relay blocked writing to it) is still attached, so it is not
// abandoned as gone; but a record unwritten for Abandon is no progress:
// the relay closes the share and the sender is told so (ProgressBounded;
// mutant no-stream-attach: it would be "gone" instead).
func TestBackpressuredReaderNoProgress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		rv, cl, _ := carrierRelayAt(t, DefaultLimits, clk.now)
		snd, _ := pairOverHTTP(t, cl) // the receiver reads no more
		sent := make(chan error, 1)
		go func() {
			for i := 0; ; i++ { // more than any loopback socket buffers
				if err := snd.Send(context.Background(), Frame{FrameWord, make([]byte, MaxFrame)}); err != nil {
					sent <- err
					return
				}
			}
		}()
		for start := time.Now(); rv.Queued() < Window*MaxFrame; sleepIn(10 * time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				t.Fatal("the relay's box never filled")
			}
		}
		sleepIn(200 * time.Millisecond) // the socket buffers fill; the relay holds its one record
		for i := 0; i < 30; i++ {
			clk.add(time.Second)
			rv.Sweep()
		}
		if n := rv.Len(); n != 1 {
			t.Fatalf("the relay holds %d sessions 30 s into a full receive stream, want 1", n)
		}
		for i := 0; i < 31; i++ {
			clk.add(time.Second)
			rv.Sweep()
		}
		if n := rv.Len(); n != 0 {
			t.Fatalf("the relay holds %d sessions after a minute without progress, want 0", n)
		}
		select {
		case err := <-sent:
			if !errors.Is(err, errNoProgress) {
				t.Fatalf("sender: %v, want %v", err, errNoProgress)
			}
		case <-afterIn(10 * time.Second):
			t.Fatal("the sender was not told")
		}
	})
}

// TestClientOpenCodeAndSize: OPEN answers the channel the sender's code
// number starts with (the relay's suffix is the list's, not the
// relay's answer), and a size over the cap is refused before any byte.
func TestClientOpenCodeAndSize(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl := memRelay(t, Limits{Cap: 1 << 20, DayBytes: 1 << 30, PerHour: 10, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30})
		ctx := context.Background()
		o, err := cl.Open(ctx, KindShare, 1000)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Mailbox.(*HTTPMailbox).Close()
		if o.Channel < 1 {
			t.Fatalf("channel %d", o.Channel)
		}
		if _, err := cl.Open(ctx, KindShare, 1<<20+1); !errors.Is(err, ErrBudget) {
			t.Fatalf("open over the cap: %v, want ErrBudget", err)
		}
	})
}

// TestCarrierSilentRelayReopened: a carrier that carries nothing, not even
// the relay's ping, for three pings is taken as broken and reopened
// (a half-open connection: no FIN ever comes).
func TestCarrierSilentRelayReopened(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int64
		stop := make(chan struct{})
		srv, _ := memServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dials.Add(1)
			if overWS {
				ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{WSProto}})
				if err != nil {
					return
				}
				defer ws.CloseNow()
				<-stop // silent
				return
			}
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + CarrierProto + "\r\n\r\n")
			_ = brw.Flush()
			<-stop // silent
		}), (*httptest.Server).Start)
		defer close(stop)
		mb := (&Client{HTTP: srv.Client(), Base: srv.URL, tune: &tune{ping: 50 * time.Millisecond}}).mailbox(KindPair, "tok", 0, false) // not resumed: this relay writes no FROM, so a reopen loses what was in flight and is counted
		defer mb.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // a bound against a hang only
		defer cancel()
		go func() { _, _ = mb.Recv(ctx) }()
		for dials.Load() < 2 {
			if ctx.Err() != nil {
				t.Fatalf("%d carriers in 30 s with a silent relay, want a reopen after 150 ms", dials.Load())
			}
			sleepIn(10 * time.Millisecond)
		}
		// the relay counts a dial when its handler runs, the client the reopen
		// once it read the 101: wait for that, not just the dial
		for n, _ := mb.Reconnects(); n == 0; n, _ = mb.Reconnects() {
			if ctx.Err() != nil {
				t.Fatal("the reopen was not counted (the Conn would not resend)")
			}
			sleepIn(10 * time.Millisecond)
		}
	})
}

// TestCarrierOverH2Relay: a relay that speaks HTTP/2 (the real one, over
// TLS with ALPN) and a client whose transport offers h2 (nfltr's pinned
// clone of http.DefaultTransport): the carrier still opens, over
// HTTP/1.1 (once the relay answered h2, the Upgrade died).
func TestCarrierOverH2Relay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv := NewRendezvous(DefaultLimits, nil)
		srv, mn := memServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch op := r.URL.Path[len("/s/v1/"):]; op {
			case "open":
				ServeOpen(w, r, rv, Kind(r.URL.Path[1:2]), ipA)
			case "claim":
				ServeClaim(w, r, rv, Kind(r.URL.Path[1:2]), ipB, nil)
			default:
				ServeCarrier(w, r, rv.End(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
			}
		}), func(srv *httptest.Server) { srv.EnableHTTP2 = true; srv.StartTLS() })
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.ForceAttemptHTTP2 = true
		tr.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
		cl := &Client{HTTP: &http.Client{Transport: tr}, Base: srv.URL, tune: &tune{udp: func() net.PacketConn { return mn.ListenUDP() }}} // its QUIC on mn too
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		o, err := cl.Open(ctx, KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		snd := o.Mailbox.(*HTTPMailbox)
		defer snd.Close()
		rcv, err := cl.ClaimSID(ctx, o.SID)
		if err != nil {
			t.Fatal(err)
		}
		defer rcv.Close()
		if err := snd.Send(ctx, Frame{FramePAKE, make([]byte, 33)}); err != nil {
			t.Fatalf("send over an h2 relay: %v", err)
		}
		if f, err := rcv.Recv(ctx); err != nil || f.Kind != FramePAKE {
			t.Fatalf("recv over an h2 relay: %v %v", f.Kind, err)
		}
	})
}

// TestClaimViaOldRelay: a relay without chaining answers the chain claim
// 404 (an unknown route): ClaimVia says ErrNoChain, nothing was claimed,
// and the client claims at the code's relay.
func TestClaimViaOldRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, _ := memServe(t, http.NotFoundHandler(), (*httptest.Server).Start)
		cl := &Client{HTTP: srv.Client(), Base: srv.URL, At: At{Relay: 2, Digits: 1}}
		if _, _, err := cl.ClaimVia(context.Background(), 1); !errors.Is(err, ErrNoChain) || !strings.Contains(err.Error(), "claims it at the code's relay") {
			t.Fatalf("a chain claim at a relay without chaining: %v, want ErrNoChain naming the next step", err)
		}
	})
}

// TestSendBrokenCarrierEndsWithItsContext: a carrier that breaks under a
// Send (the relay reset it) and does not reopen ends the Send with its
// context, not at Abandon: the Send holds the mailbox's send lock, so
// the side's Close (which tells the peer) waited behind it for a minute
// (a receiver that left mid-transfer was named to the sender only then).
func TestSendBrokenCarrierEndsWithItsContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		if overWS {
			t.Skip("the Upgrade carrier's break: the test's relay speaks only the Upgrade carrier (over WebSocket the Send failed at its dial)")
		}
		var dials atomic.Int64
		hc := pipeServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if dials.Add(1) > 1 {
				w.WriteHeader(http.StatusServiceUnavailable) // no reopen
				return
			}
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + CarrierProto + "\r\n\r\n")
			_ = brw.Flush()
			sleepIn(200 * time.Millisecond) // reads nothing: the Sends wait in their writes
			_ = conn.Close()                // the waiting write fails
		}))
		mb := (&Client{HTTP: hc, Base: "http://relay"}).mailbox(KindPair, "tok", 0, true)
		defer mb.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		body := make([]byte, MaxFrame)
		var err error
		for err == nil && time.Since(start) < Abandon {
			err = mb.Send(ctx, Frame{FrameWord, body})
		}
		// its context's error, well before Abandon; not a wall-clock bound near
		// the context's second, which a starved process passes before the
		// context's own timer runs (make test-under-load)
		if d := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || d > Abandon/2 {
			t.Fatalf("the Send ended %v after its start (its context: 1 s), err %v, want its context's", d.Round(time.Millisecond), err)
		}
	})
}

// breakingConn breaks the carrier under the next write once brk is set:
// breakFail fails it (the conn closed), breakHold holds it until the conn
// is closed (a Send's context ending kills the carrier).
type breakingConn struct {
	net.Conn
	brk  *atomic.Int32
	gone chan struct{}
	once *sync.Once
}

const (
	breakFail = 1 + iota
	breakHold
)

func (b breakingConn) Write(p []byte) (int, error) {
	switch b.brk.Swap(0) {
	case breakFail:
		_ = b.Close()
		return 0, net.ErrClosed
	case breakHold:
		<-b.gone
		return 0, net.ErrClosed
	}
	return b.Conn.Write(p)
}

func (b breakingConn) Close() error {
	b.once.Do(func() { close(b.gone) })
	return b.Conn.Close()
}

// TestCloseSurvivesACarrierBreak: the CLOSE reaches the peer after its
// carrier broke under it, and after an earlier Send's context ended
// under its write (the carrier killed). Nothing resends a CLOSE (the
// Conn resends records only), and that Send's context is not the
// mailbox's: a receiver's cancel was lost either way and the sender
// waited for the stripe's next request without end.
func TestCloseSurvivesACarrierBreak(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for _, mode := range []int32{breakFail, breakHold} {
			closeSurvives(t, mode)
		}
	})
}

func closeSurvives(t *testing.T, mode int32) {
	rv := NewRendezvous(DefaultLimits, nil)
	srv, mn := memServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch op := r.URL.Path[len("/s/v1/"):]; op {
		case "open":
			ServeOpen(w, r, rv, Kind(r.URL.Path[1:2]), ipA)
		case "claim":
			ServeClaim(w, r, rv, Kind(r.URL.Path[1:2]), ipB, nil)
		default:
			ServeCarrier(w, r, rv.End(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
		}
	}), (*httptest.Server).Start)
	var brk atomic.Int32
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := mn.Dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return breakingConn{c, &brk, make(chan struct{}), new(sync.Once)}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	o, err := (&Client{HTTP: &http.Client{Transport: tr}, Base: srv.URL}).Open(ctx, KindPair, 0)
	if err != nil {
		t.Fatal(err)
	}
	snd := o.Mailbox.(*HTTPMailbox)
	defer snd.Close()
	rcv, err := (&Client{HTTP: srv.Client(), Base: srv.URL}).ClaimSID(ctx, o.SID)
	if err != nil {
		t.Fatal(err)
	}
	defer rcv.Close()
	if err := snd.Send(ctx, Frame{FramePAKE, make([]byte, 33)}); err != nil {
		t.Fatal(err)
	}
	if _, err := rcv.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	brk.Store(mode)
	if mode == breakHold {
		sctx, scancel := context.WithTimeout(ctx, 100*time.Millisecond)
		err := snd.Send(sctx, Frame{FrameWord, make([]byte, 64)})
		scancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a Send whose context ended under its write: %v", err)
		}
	}
	if err := snd.Send(ctx, Frame{FrameClose, []byte(ReasonCancelled)}); err != nil {
		t.Fatalf("mode %d: close: %v", mode, err)
	}
	if brk.Load() != 0 {
		t.Fatalf("mode %d: nothing was written on the carrier that broke", mode)
	}
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
	defer rcancel()
	f, err := rcv.Recv(rctx)
	if rctx.Err() != nil {
		t.Fatalf("mode %d: the peer never heard the CLOSE", mode)
	}
	if f.Kind != FrameClose && !errors.Is(err, ErrCancelled) {
		t.Fatalf("mode %d: the peer got %q %v, want the CLOSE", mode, f.Kind, err)
	}
}

// writeSizes records the size of every write on a conn.
type writeSizes struct {
	net.Conn
	mu    *sync.Mutex
	sizes *[]int
}

func (w writeSizes) Write(p []byte) (int, error) {
	w.mu.Lock()
	*w.sizes = append(*w.sizes, len(p))
	w.mu.Unlock()
	return w.Conn.Write(p)
}

// TestCarrierTLSWritesBatched: over TLS, the client's carrier sends a
// 64 KiB REC (five TLS records) with one write on the socket, not one
// write per TLS record (tlsbatch, as the relay's side does); the frames
// still arrive whole and in order.
func TestCarrierTLSWritesBatched(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		if overWS {
			t.Skip("the Upgrade carrier's writes: the WebSocket library masks a client's message through its 4 KiB buffer (RFC 6455 5.3)")
		}
		rv := NewRendezvous(DefaultLimits, nil)
		srv, mn := memServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch op := r.URL.Path[len("/s/v1/"):]; op {
			case "open":
				ServeOpen(w, r, rv, Kind(r.URL.Path[1:2]), ipA)
			case "claim":
				ServeClaim(w, r, rv, Kind(r.URL.Path[1:2]), ipB, nil)
			default:
				ServeCarrier(w, r, rv.End(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
			}
		}), (*httptest.Server).StartTLS)
		var mu sync.Mutex
		var sizes []int
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := mn.Dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return writeSizes{c, &mu, &sizes}, nil
		}
		snd, rcv := pairOverHTTP(t, &Client{HTTP: &http.Client{Transport: tr}, Base: srv.URL, tune: &tune{udp: func() net.PacketConn { return mn.ListenUDP() }}}) // its QUIC on mn too
		mu.Lock()
		sizes = nil
		mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		const n = 20
		got := make(chan error, 1)
		go func() {
			for i := 0; i < n; i++ {
				f, err := rcv.Recv(ctx)
				if err == nil && (f.Kind != FrameWord || len(f.Body) != MaxFrame || f.Body[0] != byte(i)) {
					err = fmt.Errorf("frame %d: %v, %d bytes", i, f.Kind, len(f.Body))
				}
				if err != nil {
					got <- err
					return
				}
			}
			got <- nil
		}()
		for i := 0; i < n; i++ {
			if err := snd.Send(ctx, Frame{FrameWord, bytes.Repeat([]byte{byte(i)}, MaxFrame)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := <-got; err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		whole := 0
		for _, s := range sizes {
			if s > MaxFrame {
				whole++
			}
		}
		if whole < n {
			t.Fatalf("%d of %d RECs went out in one write (writes: %v); want each in one", whole, n, sizes)
		}
	})
}

// TestH1ClientInBrowserKeepsFetch: in a browser build h1Client hands back
// the caller's client as it is, no dialer added (Go's js/wasm Transport
// takes fetch only without one; TestCarrierHTTPKeepsFetch runs it there);
// elsewhere it adds them.
func TestH1ClientInBrowserKeepsFetch(t *testing.T) {
	t.Parallel()
	hc := &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}
	if h1Client(nil, true) != http.DefaultClient || h1Client(hc, true) != hc {
		t.Fatal("in a browser h1Client changed the client: its transport is not fetch's")
	}
	if tr := h1Client(hc, false).Transport.(*http.Transport); tr == hc.Transport || tr.DialTLSContext == nil {
		t.Fatal("outside a browser h1Client added no TLS dialer (batched TLS)")
	}
}

// gatedRWC is a carrier whose first Write blocks until wrote is closed
// (then succeeds) and whose Close blocks until closed is closed.
type gatedRWC struct {
	wrote, closing, closed chan struct{}
	once                   sync.Once
}

func (g *gatedRWC) Read([]byte) (int, error) { <-g.closed; return 0, io.EOF }
func (g *gatedRWC) Write(p []byte) (int, error) {
	<-g.wrote
	return len(p), nil
}
func (g *gatedRWC) Close() error {
	g.once.Do(func() { close(g.closing) })
	<-g.closed
	return nil
}

// TestRefusedCarrierIsHeard: the relay restarts and its refusal of the
// party's next carrier (it does not know the share any more) is a word of
// the relay's: Heard is that moment, not the last byte of the carrier that
// broke, so a caller tells a relay that went away from a network that did.
func TestRefusedCarrierIsHeard(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const away = 30 * time.Second
		near, far := net.Pipe()
		dials := 0
		cl := &Client{Dial: func(context.Context, *Client, Kind, string) (io.ReadWriteCloser, bool, error) {
			if dials++; dials > 1 {
				time.Sleep(away)
				return nil, false, ErrUsedOrWrong
			}
			return near, false, nil
		}}
		m := cl.mailbox(KindPair, "tok", 0, false)
		defer m.Close()
		synctest.Wait()
		_ = far.Close() // the carrier breaks
		start := time.Now()
		if _, err := m.Recv(t.Context()); !errors.Is(err, ErrRelayGone) {
			t.Fatalf("recv from a relay back without the share: %v, want ErrRelayGone", err)
		}
		if took, ago := time.Since(start), time.Since(m.Heard()); took < away || ago != 0 {
			t.Fatalf("refused %v after the carrier broke, the relay last heard %v before that; want its refusal heard as it came", took, ago)
		}
	})
}

// TestSendWaitsForItsContextsKill: a Send whose context ends
// while its write is in flight, the write then succeeding, returns only
// once the kill its context started has run: else that kill lands on the
// NEXT Send (the CLOSE) and takes it down. Forced order in a synctest
// bubble (mutant send-no-kill-wait: Send returns while the kill runs).
func TestSendWaitsForItsContextsKill(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := &gatedRWC{wrote: make(chan struct{}), closing: make(chan struct{}), closed: make(chan struct{})}
		dials := 0
		cl := &Client{Dial: func(context.Context, *Client, Kind, string) (io.ReadWriteCloser, bool, error) {
			if dials++; dials > 1 {
				return nil, false, ErrUsedOrWrong
			}
			return g, false, nil
		}}
		m := cl.mailbox(KindPair, "tok", 0, false)
		ctx, cancel := context.WithCancel(context.Background())
		sent := make(chan error, 1)
		go func() { sent <- m.Send(ctx, Frame{Kind: FrameWord, Body: []byte("r")}) }()
		synctest.Wait() // the write is in flight
		cancel()
		synctest.Wait() // the kill runs: Close blocks
		close(g.wrote)
		synctest.Wait()
		select {
		case err := <-sent:
			t.Errorf("Send returned (%v) while its cancelled context's kill still runs: that kill takes down the next Send", err)
			sent <- err
		default:
		}
		close(g.closed)
		<-sent
		_ = m.Close()
	})
}

// TestRelaySlowFrameIsNotSilence (mutant relay-silence-by-frame): the
// relay's carrier read deadline (carrierSilence) restarts at every read
// that got bytes, not only at a whole frame: a frame whose bytes arrive
// slower than the bound (a QUIC carrier recovering a loss, a starved
// party) is progress. Red before: TestTakeoverSlowAnswer's QUIC carrier
// was cut inside a 64 KiB REC on a loaded laptop. Here a ping arrives one
// byte per read: each read restarts the bound.
func TestRelaySlowFrameIsNotSilence(t *testing.T) {
	t.Parallel()
	var up bytes.Buffer
	_ = WriteFrame(&up, Frame{Kind: FrameNotice, Body: []byte{byte(NoticePing)}})
	reads := up.Len()
	alive := 0
	err := serveUp(context.Background(), iotest.OneByteReader(&up), nil, func() { alive++ }, nil)
	if err != io.EOF {
		t.Fatalf("serveUp: %v, want the party's EOF", err)
	}
	if alive < reads {
		t.Fatalf("the read deadline restarted %d times over a frame of %d one-byte reads: a slow frame is cut as silence", alive, reads)
	}
}
