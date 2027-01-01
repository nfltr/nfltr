// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// phone is a party whose app the phone's system suspends: its connections
// are cut, and none is opened until it runs again.
type phone struct {
	cl     *Client
	frozen atomic.Bool
}

// newPhone is cl for one party. plain: its carriers do not resume the hop
// (as a chained claim's and a WebSocket's).
func newPhone(cl *Client, plain bool) *phone {
	p := &phone{}
	tr := cl.HTTP.Transport.(*http.Transport).Clone()
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if p.frozen.Load() {
			return nil, errors.New("suspended")
		}
		return dial(ctx, network, addr)
	}
	p.cl = &Client{HTTP: &http.Client{Transport: tr}, Base: cl.Base}
	if plain {
		p.cl.Dial = DialUpgrade
	}
	return p
}

// suspend cuts e's carrier for good until p runs again.
func (p *phone) suspend(e suspendEnd) {
	p.frozen.Store(true)
	e.mb.cmu.Lock()
	defer e.mb.cmu.Unlock()
	if c := e.mb.cur; c != nil {
		c.kill()
	}
}

// pausePair is a share whose two parties are phones; end 0 is the sender. The
// ends are a slice, not an array: on arm64 Go (1.25 to 1.27.5) lets the
// collector free what a local array of structs points to while e[1-me] is
// still in use, and every test of the package then crashes.
func pausePair(t *testing.T, ctx context.Context, plain bool) (*Rendezvous, [2]*phone, []suspendEnd) {
	t.Helper()
	rv, cl, _ := carrierRelayAt(t, DefaultLimits, nil)
	ps := [2]*phone{newPhone(cl, plain), newPhone(cl, plain)}
	s, r := suspendPair(t, ctx, ps[0].cl, ps[1].cl)
	if !s.c.CanPark() || !r.c.CanPark() {
		t.Fatal("the relay did not say that it holds a paused share")
	}
	return rv, ps, []suspendEnd{s, r}
}

// wantWord reads e's next word.
func wantWord(t *testing.T, ctx context.Context, e suspendEnd, want []byte) {
	t.Helper()
	w, err := e.c.RecvWord(ctx)
	if err != nil || !bytes.Equal(w, want) {
		t.Fatalf("read %q, %v; want %q", w, err, want)
	}
}

// eachPause runs f in a bubble for the sender and the receiver as the end
// that pauses, on carriers that resume the hop and on ones that do not.
func eachPause(t *testing.T, f func(t *testing.T, ctx context.Context, me int, plain bool)) {
	t.Helper()
	for me, who := range []string{"sender", "receiver"} {
		for _, plain := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/plain=%v", who, plain), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
					defer cancel()
					f(t, ctx, me, plain)
				})
			})
		}
	}
}

// TestSuspendedThreeMinutesResumes: a phone suspends the app and kills its
// connections; the same share goes on, both ways, when the app is back
// three minutes later. Its other end learns of the pause and how long it may
// last, and neither its 20 s for an end that left nor the relay's 60 s end
// the share.
func TestSuspendedThreeMinutesResumes(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		_, ps, e := pausePair(t, ctx, plain)
		transfer(t, ctx, e[me].c, e[1-me].c, 8, nil)
		if err := e[me].c.Park(ctx); err != nil {
			t.Fatal(err)
		}
		ps[me].suspend(e[me])
		wantWord(t, ctx, e[1-me], parkWord)
		if left := e[1-me].mb.PauseLeft(); left < ParkFor-time.Second || left > ParkFor {
			t.Fatalf("the pause lasts %v more, want about %v", left, ParkFor)
		}
		sleepIn(3 * time.Minute)
		ps[me].frozen.Store(false)
		if err := e[me].c.Back(ctx); err != nil {
			t.Fatal(err)
		}
		wantWord(t, ctx, e[1-me], backWord)
		if left := e[1-me].mb.PauseLeft(); left != 0 {
			t.Fatalf("the pause ended, but lasts %v more", left)
		}
		transfer(t, ctx, e[me].c, e[1-me].c, 8, nil)
		transfer(t, ctx, e[1-me].c, e[me].c, 8, nil)
	})
}

// TestPauseKeepsTheCarrier: a pause whose connection lives through it (a
// short one, or Android's) ends on the same carrier, and nothing was written
// on it meanwhile.
func TestPauseKeepsTheCarrier(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, _ bool) {
		rv, _, e := pausePair(t, ctx, false)
		if err := e[me].c.Park(ctx); err != nil {
			t.Fatal(err)
		}
		wantWord(t, ctx, e[1-me], parkWord)
		if err := e[1-me].c.SendWord(ctx, []byte("meanwhile")); err != nil {
			t.Fatal(err)
		}
		sleepIn(5 * time.Second)
		if err := e[me].c.Back(ctx); err != nil {
			t.Fatal(err)
		}
		wantWord(t, ctx, e[me], []byte("meanwhile"))
		wantWord(t, ctx, e[1-me], backWord)
		rv.mu.Lock()
		for src, h := range rv.heldBy {
			if h.parked != 0 {
				t.Errorf("%v still counts %d paused shares", src, h.parked)
			}
		}
		rv.mu.Unlock()
		transfer(t, ctx, e[1-me].c, e[me].c, 8, nil)
	})
}

// TestPauseTenMinutes: a phone that stays away ends the share after ParkFor,
// at the relay and at its other end, and reads why when it is back. The
// relay then holds nothing of the share.
func TestPauseTenMinutes(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		rv, ps, e := pausePair(t, ctx, plain)
		if err := e[me].c.Park(ctx); err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		ps[me].suspend(e[me])
		wantWord(t, ctx, e[1-me], parkWord)
		if _, err := e[1-me].c.RecvWord(ctx); !errors.Is(err, ErrPauseOver) {
			t.Fatalf("the other end read %v, want ErrPauseOver", err)
		}
		if d := time.Since(at); d < ParkFor-time.Second || d > ParkFor+3*sweepTick {
			t.Fatalf("the pause ended after %v, want %v", d, ParkFor)
		}
		sleepIn(time.Minute)
		ps[me].frozen.Store(false)
		_ = e[me].c.Back(ctx)
		if _, err := e[me].c.RecvWord(ctx); !errors.Is(err, ErrPauseOver) {
			t.Fatalf("the paused end read %v, want ErrPauseOver", err)
		}
		rv.mu.Lock()
		defer rv.mu.Unlock()
		if n := len(rv.byTok); n != 0 {
			t.Fatalf("the relay still holds %d ends", n)
		}
		for src, h := range rv.heldBy {
			if h.parked != 0 {
				t.Fatalf("%v still counts %d paused shares", src, h.parked)
			}
		}
	})
}

// TestPauseEndsAloneAtTheOtherEnd: a relay that never ends a pause does not
// hold the other end: its own timer ends the share.
func TestPauseEndsAloneAtTheOtherEnd(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		rv, ps, e := pausePair(t, ctx, plain)
		if err := e[me].c.Park(ctx); err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		ps[me].suspend(e[me])
		wantWord(t, ctx, e[1-me], parkWord)
		rv.mu.Lock()
		for _, end := range rv.byTok {
			end.b.pause.until[me] = at.Add(time.Hour)
			rv.fix(end.b)
		}
		rv.mu.Unlock()
		if _, err := e[1-me].c.RecvWord(ctx); !errors.Is(err, ErrPauseOver) {
			t.Fatalf("the other end read %v, want ErrPauseOver", err)
		}
		if d := time.Since(at); d < ParkFor-time.Second || d > ParkFor+time.Second {
			t.Fatalf("the pause ended after %v, want %v", d, ParkFor)
		}
	})
}

// TestBothPaused: each end's pause has its own bound, and the share goes on
// once both are back, whoever is first.
func TestBothPaused(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		_, ps, e := pausePair(t, ctx, plain)
		for i, after := range []time.Duration{4 * time.Minute, 5 * time.Minute} {
			k := (me + i) % 2
			if err := e[k].c.Park(ctx); err != nil {
				t.Fatal(err)
			}
			ps[k].suspend(e[k])
			if i == 0 {
				wantWord(t, ctx, e[1-k], parkWord)
			}
			sleepIn(after)
		}
		ps[me].frozen.Store(false) // away for 9 minutes; the other for 5
		if err := e[me].c.Back(ctx); err != nil {
			t.Fatal(err)
		}
		wantWord(t, ctx, e[me], parkWord)
		sleepIn(4 * time.Minute) // the first pause's 10 minutes pass; the second's do not
		ps[1-me].frozen.Store(false)
		if err := e[1-me].c.Back(ctx); err != nil {
			t.Fatal(err)
		}
		wantWord(t, ctx, e[1-me], backWord)
		wantWord(t, ctx, e[me], backWord)
		transfer(t, ctx, e[me].c, e[1-me].c, 8, nil)
		transfer(t, ctx, e[1-me].c, e[me].c, 8, nil)
	})
}

// TestCancelWhilePaused: the other end's last word and its CLOSE wait at the
// relay for the paused end, which reads both when it is back.
func TestCancelWhilePaused(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		rv, ps, e := pausePair(t, ctx, plain)
		if err := e[me].c.Park(ctx); err != nil {
			t.Fatal(err)
		}
		ps[me].suspend(e[me])
		wantWord(t, ctx, e[1-me], parkWord)
		for _, w := range []string{"one", "two"} {
			if err := e[1-me].c.SendWord(ctx, []byte(w)); err != nil {
				t.Fatal(err)
			}
		}
		if err := e[1-me].c.Close(ctx, ReasonFailed); err != nil {
			t.Fatal(err)
		}
		if err := e[1-me].mb.CloseSend(); err != nil { // the relay has the CLOSE
			t.Fatal(err)
		}
		_ = e[1-me].mb.Close()
		sleepIn(5 * time.Minute)
		ps[me].frozen.Store(false)
		_ = e[me].c.Back(ctx)
		wantWord(t, ctx, e[me], []byte("one"))
		wantWord(t, ctx, e[me], []byte("two"))
		if _, err := e[me].c.RecvWord(ctx); !errors.Is(err, ErrPeerFailed) {
			t.Fatalf("the paused end read %v, want the other side's CLOSE", err)
		}
		sleepIn(time.Minute)
		rv.mu.Lock()
		defer rv.mu.Unlock()
		if n := len(rv.byTok); n != 0 {
			t.Fatalf("the relay still holds %d ends", n)
		}
	})
}

// TestPausesPerSourceCapped: a source whose paused shares are at the cap
// gets a named refusal, and the share ends at once at its other end.
func TestPausesPerSourceCapped(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		rv, _, e := pausePair(t, ctx, plain)
		rv.mu.Lock()
		for _, end := range rv.byTok {
			h := rv.heldBy[end.b.from]
			h.parked = rv.lim.parks()
			rv.heldBy[end.b.from] = h
		}
		rv.mu.Unlock()
		if err := e[me].c.Park(ctx); !errors.Is(err, ErrParkFull) {
			t.Fatalf("Park said %v, want ErrParkFull", err)
		}
		if err := e[me].c.Close(ctx, ReasonSuspended); err != nil {
			t.Fatal(err)
		}
		if _, err := e[1-me].c.RecvWord(ctx); !errors.Is(err, ErrPeerSuspended) {
			t.Fatalf("the other end read %v, want the CLOSE", err)
		}
	})
}

// TestPauseWithoutResume: the words sent as the connections went are not
// lost on a carrier that does not resume the hop: the relay says how many it
// read, and the rest goes again.
func TestPauseWithoutResume(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		_, ps, e := pausePair(t, ctx, plain)
		e[me].mb.cmu.Lock()
		c := e[me].mb.cur
		e[me].mb.cmu.Unlock()
		ps[me].frozen.Store(true)
		if !plain {
			t.Skip("the hop's resume has its own tests (resume_test.go)")
		}
		_ = c.rwc.Close() // written into a dead connection
		short, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = e[me].c.Park(short) // iOS's few seconds pass without the relay's answer
		cancel()
		sleepIn(15 * time.Second)
		ps[me].frozen.Store(false)
		if err := e[me].c.Back(ctx); err != nil {
			t.Fatal(err)
		}
		wantWord(t, ctx, e[1-me], parkWord)
		wantWord(t, ctx, e[1-me], backWord)
		transfer(t, ctx, e[me].c, e[1-me].c, 8, nil)
		transfer(t, ctx, e[1-me].c, e[me].c, 8, nil)
	})
}

// TestPauseDoesNotMoveTheDeadline: a paused share ends at its own deadline,
// and the paused end reads that when it is back.
func TestPauseDoesNotMoveTheDeadline(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		rv, ps, e := pausePair(t, ctx, plain)
		at := time.Now()
		rv.mu.Lock()
		for _, end := range rv.byTok {
			end.b.dl = at.Add(4 * time.Minute)
			rv.fix(end.b)
		}
		rv.mu.Unlock()
		if err := e[me].c.Park(ctx); err != nil {
			t.Fatal(err)
		}
		ps[me].suspend(e[me])
		wantWord(t, ctx, e[1-me], parkWord)
		if _, err := e[1-me].c.RecvWord(ctx); !errors.Is(err, ErrExpired) {
			t.Fatalf("the other end read %v, want ErrExpired", err)
		}
		if d := time.Since(at); d < 4*time.Minute || d > 4*time.Minute+3*sweepTick {
			t.Fatalf("the share ended after %v, want its deadline, 4m", d)
		}
		sleepIn(time.Minute)
		ps[me].frozen.Store(false)
		_ = e[me].c.Back(ctx)
		if _, err := e[me].c.RecvWord(ctx); !errors.Is(err, ErrExpired) {
			t.Fatalf("the paused end read %v, want ErrExpired", err)
		}
	})
}

// TestPauseHoldsWhatItReads: the relay writes nothing on the carrier an end
// paused on: its reader is suspended, and what went there could die with it.
func TestPauseHoldsWhatItReads(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		rv, ps, e := pausePair(t, ctx, plain)
		if err := e[me].c.Park(ctx); err != nil {
			t.Fatal(err)
		}
		wantWord(t, ctx, e[1-me], parkWord)
		if err := e[1-me].c.SendWord(ctx, []byte("meanwhile")); err != nil {
			t.Fatal(err)
		}
		sleepIn(5 * time.Second)
		rv.mu.Lock()
		b := rv.byTok[e[me].mb.tok].b
		n, out := len(b.q[me]), b.out[me]
		rv.mu.Unlock()
		if n != 1 || out != 0 {
			t.Fatalf("%d words wait and %d were written, want 1 and 0", n, out)
		}
		ps[me].suspend(e[me])
		sleepIn(time.Minute)
		ps[me].frozen.Store(false)
		if err := e[me].c.Back(ctx); err != nil {
			t.Fatal(err)
		}
		wantWord(t, ctx, e[me], []byte("meanwhile"))
	})
}

// TestVanishedStaysTwentySeconds: an end that goes without PARK is taken as
// gone after PeerLeftAfter, as before.
func TestVanishedStaysTwentySeconds(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		_, ps, e := pausePair(t, ctx, plain)
		at := time.Now()
		ps[me].suspend(e[me])
		if _, err := e[1-me].c.RecvWord(ctx); !errors.Is(err, ErrPeerLeft) {
			t.Fatalf("the other end read %v, want ErrPeerLeft", err)
		}
		if d := time.Since(at); d < PeerLeftAfter || d > PeerLeftAfter+2*time.Second {
			t.Fatalf("after %v, want %v", d, PeerLeftAfter)
		}
	})
}

type suspendEnd struct {
	c  *Session
	mb *HTTPMailbox
}

// suspendPair is shareConns with the receiver on its own Client.
func suspendPair(t *testing.T, ctx context.Context, scl, rcl *Client) (suspendEnd, suspendEnd) {
	t.Helper()
	o, err := scl.Open(ctx, KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	smb := o.Mailbox.(*HTTPMailbox)
	t.Cleanup(func() { _ = smb.Close() })
	code, pw, _ := NewCode(numberOf(o))
	sd := NewSender(Secret{KindShare, o.SID, pw, FormWords}, time.Now(), nil)
	sch := make(chan res, 1)
	go func() { c, err := sd.Exchange(ctx, smb); sch <- res{c, err} }()
	num, rpw, _ := ParseCode(code)
	ch := channelOf(num)
	rmb, sid, err := rcl.ClaimChannel(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rmb.Close() })
	rc, err := ReceiveSession(ctx, rmb, Secret{KindShare, sid, rpw, FormWords}, nil)
	sr := <-sch
	if err != nil || sr.err != nil {
		t.Fatalf("handshake: receiver %v, sender %v", err, sr.err)
	}
	return suspendEnd{sr.c, smb}, suspendEnd{rc, rmb}
}

// TestPeerLostWhilePaused: an end that goes for good while the other is
// paused left; the share did not expire.
func TestPeerLostWhilePaused(t *testing.T) {
	t.Parallel()
	eachPause(t, func(t *testing.T, ctx context.Context, me int, plain bool) {
		_, ps, e := pausePair(t, ctx, plain)
		if err := e[me].c.Park(ctx); err != nil {
			t.Fatal(err)
		}
		ps[me].suspend(e[me])
		wantWord(t, ctx, e[1-me], parkWord)
		_ = e[1-me].mb.Close()
		sleepIn(5 * time.Minute)
		ps[me].frozen.Store(false)
		_ = e[me].c.Back(ctx)
		if _, err := e[me].c.RecvWord(ctx); !errors.Is(err, ErrPeerGone) {
			t.Fatalf("the paused end read %v, want that the other side left", err)
		}
	})
}
