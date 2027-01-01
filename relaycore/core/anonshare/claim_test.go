// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The claim on the carrier's own request (claim.go, spec/ClaimCarrier.tla).

// claimFault is what happens to a connection that carries a claim.
type claimFault struct {
	reads int64         // it breaks once the claimer read this many bytes of the relay's answer
	hush  bool          // it brings the claimer nothing and never breaks
	late  time.Duration // the relay gets what the claimer writes this much later, though the claimer closed it
}

// faulty puts f on the first n connections cl opens that carry a claim.
func faulty(cl *Client, n int, f claimFault) *Client {
	tr := cl.HTTP.Transport.(*http.Transport).Clone()
	dial := tr.DialContext
	left := new(atomic.Int64)
	left.Store(int64(n))
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &faultyConn{Conn: c, f: f, left: left, closed: make(chan struct{})}, nil
	}
	return &Client{HTTP: &http.Client{Transport: tr}, Base: cl.Base, Dial: cl.Dial, tune: cl.tune}
}

type faultyConn struct {
	net.Conn
	f      claimFault
	left   *atomic.Int64
	on     atomic.Bool // it carries a claim, and has the fault
	n      atomic.Int64
	once   sync.Once
	closed chan struct{}
}

func (c *faultyConn) Write(b []byte) (int, error) {
	if bytes.HasPrefix(b, []byte("GET ")) && bytes.Contains(b[:min(len(b), 64)], []byte("/claim ")) && c.left.Add(-1) >= 0 {
		c.on.Store(true)
	}
	if !c.on.Load() || c.f.late == 0 {
		return c.Conn.Write(b)
	}
	held := bytes.Clone(b)
	go func() {
		sleepIn(c.f.late)
		_, _ = c.Conn.Write(held)
		go func() { _, _ = io.Copy(io.Discard, c.Conn) }()
		sleepIn(time.Second)
		_ = c.Conn.Close()
	}()
	return len(b), nil
}

func (c *faultyConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.on.Load() || err != nil {
		return n, err
	}
	switch at := c.n.Add(int64(n)); {
	case c.f.hush || c.f.late > 0:
		<-c.closed
		return 0, net.ErrClosed
	case at >= c.f.reads:
		n = max(0, n-int(at-c.f.reads))
		_ = c.Close()
		return n, io.ErrUnexpectedEOF
	}
	return n, nil
}

func (c *faultyConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	if c.on.Load() && c.f.late > 0 {
		return nil // what it wrote is still on its way
	}
	return c.Conn.Close()
}

// TestClaimAnswerLost (ClaimCarrier.tla NeverSilent, NeverBurned,
// ClaimedOnce; Undisturbed;
// mutants claim-no-id, claim-no-retry): the claim's connection breaks before the answer,
// inside it, or brings nothing: the claimer asks again and gets the end it
// had claimed, the share runs on it, and the claim is charged once. Another
// claimer is still told the code is used.
func TestClaimAnswerLost(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]claimFault{
		"before the answer":      {},
		"inside the switch":      {reads: 20},
		"inside the answer":      {reads: int64(len(switched)) + 9},
		"no answer":              {hush: true},
		"the request comes late": {late: claimWait + 5*time.Second},
	} {
		for _, lost := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s/%d", name, lost), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					if lost > 1 && (f.hush || f.late > 0) {
						lost = 2 // the end waits Handshake for its claimer
					}
					rv, cl := memRelay(t, DefaultLimits)
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()
					s, r, _, _ := shareConns(t, ctx, faulty(cl, lost, f))
					if f.late > 0 { // the late requests come while the share runs, and take nothing from it
						for range 40 {
							transfer(t, ctx, s, r, 4, nil)
							time.Sleep(time.Second)
						}
					}
					transfer(t, ctx, s, r, 16, nil)
					rv.mu.Lock()
					src := rv.sourceOf(ipB)
					open, free := src.claims, src.failed.TokensAt(rv.now()) >= float64(src.failed.Burst())
					var ch int
					for ch = range rv.byCh {
					}
					rv.mu.Unlock()
					if open != 0 || !free {
						t.Fatalf("a claim that paired left %d claims open (a failed one charged: %v)", open, !free)
					}
					if _, _, err := cl.ClaimChannel(ctx, ch); !errors.Is(err, ErrUsedOrWrong) || errors.Is(err, ErrClaimLost) {
						t.Fatalf("another claimer: %v, want ErrUsedOrWrong", err)
					}
				})
			})
		}
	}
}

// TestClaimIDOwnsTheEnd (ClaimCarrier.tla CarrierIsClaimers, ClaimedOnce,
// Undisturbed; mutants claim-any-id, claim-late-takes): the claim's id gets
// the end again, free of charge, until the claimer's first frame; from then
// on it is refused as any other id is, still free of charge.
func TestClaimIDOwnsTheEnd(t *testing.T) {
	t.Parallel()
	rv := NewRendezvous(DefaultLimits, nil)
	o, err := rv.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	w := ThisWire
	ask := func(id byte) (*RelayEnd, bool, error) {
		return rv.ClaimEnd(KindShare, &Claim{V: RecordVersion, W: &w, ID: bytes.Repeat([]byte{id}, 16), Channel: o.Channel}, ipB)
	}
	e, again, err := ask(1)
	if err != nil || again {
		t.Fatalf("the claim: again %v, %v", again, err)
	}
	claims := rv.sourceOf(ipB).claims
	if x, _, err := ask(2); !errors.Is(err, ErrUsedOrWrong) || x != nil {
		t.Fatalf("another id: %v, want used or wrong", err)
	}
	if x, again, err := ask(1); err != nil || !again || x != e {
		t.Fatalf("the same id: the same end %v, again %v, %v", x == e, again, err)
	}
	failed := rv.sourceOf(ipB).failed.TokensAt(rv.now())
	if err := e.Send(context.Background(), Frame{Kind: FramePAKE, Body: make([]byte, 33)}); err != nil {
		t.Fatal(err)
	}
	if x, _, err := ask(1); !errors.Is(err, ErrUsedOrWrong) || x != nil {
		t.Fatalf("the same id once its claimer spoke: %v, want used or wrong", err)
	}
	if n := rv.sourceOf(ipB).claims; n != claims || rv.sourceOf(ipB).failed.TokensAt(rv.now()) < failed {
		t.Fatalf("the claim's own id was charged: %d claims open, had %d", n, claims)
	}
}

// TestClaimLost: a claim whose answer was lost and whose end is gone when it
// is asked again, and one no later connection reaches the relay with, end
// with ErrClaimLost, never as a wrong code (ClaimCarrier.tla NeverSilent;
// mutant claim-lost-quiet).
func TestClaimLost(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]bool{"the end is gone": true, "the relay stays away": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				rv, cl := memRelay(t, DefaultLimits)
				ctx := context.Background()
				o, err := cl.Open(ctx, KindShare, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer o.Mailbox.(*HTTPMailbox).Close()
				n := 1000
				if end {
					n = 1
					cl.tune = &tune{retryFirst: 5 * time.Second}
					time.AfterFunc(time.Second, func() { _ = o.Mailbox.Send(ctx, Frame{Kind: FrameClose}) })
				}
				start := time.Now()
				_, _, err = faulty(cl, n, claimFault{}).ClaimChannel(ctx, o.Channel)
				if !errors.Is(err, ErrClaimLost) || !strings.Contains(err.Error(), "share again") {
					t.Fatalf("%v, want ErrClaimLost naming the next step", err)
				}
				if d := time.Since(start); d > Handshake {
					t.Fatalf("told after %v, want within %v: the relay holds the end no longer", d, Handshake)
				}
				_ = o.Mailbox.Send(ctx, Frame{Kind: FrameClose})
				sleepIn(2 * Abandon)
				rv.Sweep()
				if n := rv.Len(); n != 0 {
					t.Fatalf("%d sessions left at the relay", n)
				}
			})
		})
	}
}

// TestClaimNeedsACarrier: a claim that no carrier can come of claims
// nothing: a request without its Upgrade, of another carrier, without an id.
// The code stays the receiver's (mutant claim-any-carrier).
func TestClaimNeedsACarrier(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl := memRelay(t, DefaultLimits)
		ctx := context.Background()
		o, err := cl.Open(ctx, KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Mailbox.(*HTTPMailbox).Close()
		ask := func(id []byte, change func(*http.Request)) error {
			w := ThisWire
			b, _ := json.Marshal(Claim{V: RecordVersion, W: &w, ID: id, Channel: o.Channel})
			req, err := carrierRequest(ctx, cl, KindShare, opClaim+claimMark+base64.RawURLEncoding.EncodeToString(b))
			if err != nil {
				t.Fatal(err)
			}
			change(req)
			resp, err := cl.HTTP.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusSwitchingProtocols {
				t.Fatal("the relay switched")
			}
			return statusErr(resp)
		}
		id := bytes.Repeat([]byte{1}, 16)
		if err := ask(id, func(r *http.Request) { r.Header.Del("Upgrade"); r.Header.Del("Connection") }); err == nil {
			t.Fatal("a claim without its Upgrade was taken")
		}
		if err := ask(id, func(r *http.Request) { r.Header.Set("Upgrade", "nfltr-share/9") }); !errors.Is(err, ErrUpdate) {
			t.Fatalf("a claim on another carrier: %v, want ErrUpdate", err)
		}
		if err := ask(id[:8], func(*http.Request) {}); !errors.Is(err, ErrUpdate) {
			t.Fatalf("a claim with half an id: %v, want ErrUpdate", err)
		}
		mb, _, err := cl.ClaimChannel(ctx, o.Channel)
		if err != nil {
			t.Fatalf("the code after claims that became no carrier: %v", err)
		}
		_ = mb.Close()
	})
}

// TestClaimWebSocket: a browser's claim is a subprotocol of its WebSocket;
// a refusal reaches it as the END it can read, and the code as used.
func TestClaimWebSocket(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl := memRelay(t, DefaultLimits)
		cl.Dial = DialWebSocket
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		s, r, _, _ := shareConns(t, ctx, cl)
		transfer(t, ctx, s, r, 16, nil)
		if _, _, err := cl.ClaimChannel(ctx, 1); !errors.Is(err, ErrUsedOrWrong) || errors.Is(err, ErrClaimLost) {
			t.Fatalf("a wrong code over WebSocket: %v, want ErrUsedOrWrong", err)
		}
	})
}

// killedAt is cl for a party that dies at its connections' nth read or
// write: each of them is cut there and no other opens. fired: it died.
func killedAt(cl *Client, n int64) (c *Client, fired func() bool) {
	tr := cl.HTTP.Transport.(*http.Transport).Clone()
	dial := tr.DialContext
	k := &kill{left: n}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if k.dead() {
			return nil, errors.New("this party was killed")
		}
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		k.mu.Lock()
		k.conns = append(k.conns, c)
		k.mu.Unlock()
		return &killConn{c, k}, nil
	}
	return &Client{HTTP: &http.Client{Transport: tr}, Base: cl.Base, Dial: cl.Dial, tune: cl.tune}, k.dead
}

type kill struct {
	mu    sync.Mutex
	left  int64
	conns []net.Conn
}

func (k *kill) dead() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.left <= 0
}

func (k *kill) step() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.left--; k.left == 0 {
		for _, c := range k.conns {
			_ = c.Close()
		}
	}
}

type killConn struct {
	net.Conn
	k *kill
}

func (c *killConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.k.step()
	return n, err
}

func (c *killConn) Write(b []byte) (int, error) {
	c.k.step()
	return c.Conn.Write(b)
}

// TestClaimEitherSideKilled: the sender, or the receiver, dies at each read
// and write of its share's start, one after the other: the one that lives is
// told, not left waiting, and once both are gone the relay holds no session
// and no connection.
func TestClaimEitherSideKilled(t *testing.T) {
	t.Parallel()
	for _, who := range []string{"sender", "receiver"} {
		t.Run(who, func(t *testing.T) {
			t.Parallel()
			for n := int64(1); ; n++ {
				if n > 300 {
					t.Fatal("the share's start never ended")
				}
				died := false
				synctest.Test(t, func(t *testing.T) { died = killedStart(t, who, n) })
				if !died {
					t.Logf("killed at each of %d reads and writes", n-1)
					if n < 10 {
						t.Fatalf("only %d steps: the start is longer", n-1)
					}
					return
				}
			}
		})
	}
}

// TestWrongCodeLeavesNothing: the right number with wrong words, and a
// number no share has: both sides are told, and the relay holds no session
// and no connection for either.
func TestWrongCodeLeavesNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl, conns := carrierRelay(t, DefaultLimits)
		cl.Dial = nil
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		o, err := cl.Open(ctx, KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, pw, _ := NewCode(numberOf(o))
		_, wrong, _ := NewCode(numberOf(o))
		sent := make(chan error, 1)
		go func() {
			_, err := NewSender(Secret{KindShare, o.SID, pw, FormWords}, time.Now(), nil).Exchange(ctx, o.Mailbox)
			sent <- err
		}()
		if _, _, err := cl.ClaimChannel(ctx, o.Channel+1); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("a number no share has: %v, want used or wrong", err)
		}
		mb, sid, err := cl.ClaimChannel(ctx, o.Channel)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReceiveSession(ctx, mb, Secret{KindShare, sid, wrong, FormWords}, nil); err == nil {
			t.Fatal("the wrong words paired")
		}
		if err := <-sent; err == nil || ctx.Err() != nil {
			t.Fatalf("the sender after the wrong words: %v", err)
		}
		_ = mb.Close()
		_ = o.Mailbox.(*HTTPMailbox).Close()
		sleepIn(3 * Abandon)
		rv.Sweep()
		sleepIn(5 * time.Second)
		if l, c := rv.Len(), conns.Load(); l != 0 || c != 0 {
			t.Fatalf("the relay is left with %d sessions and %d connections", l, c)
		}
	})
}

// unclaimed: the relay holds a session no one claimed.
func unclaimed(rv *Rendezvous) bool {
	rv.mu.Lock()
	defer rv.mu.Unlock()
	for _, b := range rv.byCh {
		if b.st == stOpen {
			return true
		}
	}
	return false
}

// killedStart runs a share's start and one word with who killed at its nth
// read or write, and reports whether that came.
func killedStart(t *testing.T, who string, n int64) bool {
	rv, scl, conns := carrierRelay(t, DefaultLimits)
	scl.Dial = nil
	rcl := scl
	var died func() bool
	if who == "sender" {
		scl, died = killedAt(scl, n)
	} else {
		rcl, died = killedAt(rcl, n)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	start := time.Now()
	told := func(party string, err error) {
		if ctx.Err() != nil || time.Since(start) > 3*time.Minute {
			t.Fatalf("%s killed at step %d: the %s waited %v (%v)", who, n, party, time.Since(start), err)
		}
		if err != nil && !died() {
			t.Fatalf("step %d never came, yet the %s got %v", n, party, err)
		}
	}
	o, err := scl.Open(ctx, KindShare, 0)
	if err == nil {
		code, pw, _ := NewCode(numberOf(o))
		sent := make(chan error, 1)
		go func() {
			s, err := NewSender(Secret{KindShare, o.SID, pw, FormWords}, start, nil).Exchange(ctx, o.Mailbox)
			if err == nil {
				if err = s.SendWord(ctx, []byte("a word")); err == nil {
					_, err = s.RecvWord(ctx)
				}
			}
			sent <- err
		}()
		num, rpw, _ := ParseCode(code)
		rmb, sid, err := rcl.ClaimChannel(ctx, channelOf(num))
		if err == nil {
			var r *Session
			if r, err = ReceiveSession(ctx, rmb, Secret{KindShare, sid, rpw, FormWords}, nil); err == nil {
				if _, err = r.RecvWord(ctx); err == nil {
					err = r.SendWord(ctx, []byte("another"))
				}
			}
		}
		if err != nil && died() && unclaimed(rv) { // the code is still good: its sender waits for the next receiver
			_ = o.Mailbox.(*HTTPMailbox).Close()
			<-sent
		} else {
			told("receiver", err)
			told("sender", <-sent)
		}
		if rmb != nil {
			_ = rmb.Close()
		}
		_ = o.Mailbox.(*HTTPMailbox).Close()
	} else {
		told("sender", err)
	}
	d := died()
	sleepIn(3 * Abandon)
	rv.Sweep()
	sleepIn(5 * time.Second)
	if l, c := rv.Len(), conns.Load(); l != 0 || c != 0 {
		t.Fatalf("%s killed at step %d: the relay is left with %d sessions and %d connections", who, n, l, c)
	}
	return d
}
