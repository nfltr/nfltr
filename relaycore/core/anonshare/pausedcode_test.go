// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// A sender whose phone suspends the app before anybody entered the code
// (spec/SharePark.tla, Open).

// waiting is a share whose code nobody entered yet; its two parties are
// phones, end 0 the sender.
type waiting struct {
	t    *testing.T
	ctx  context.Context
	rv   *Rendezvous
	ps   [2]*phone
	smb  *HTTPMailbox
	rmb  *HTTPMailbox
	code string
	sch  chan res // how the sender's Exchange ended
	rch  chan res // the claimer's ReceiveSession
	mu   sync.Mutex
	told []time.Duration // what the claimer's relay said of the sender's pause
	at   []time.Time
}

func newWaiting(t *testing.T, ctx context.Context, plain bool) *waiting {
	t.Helper()
	n := memnettest.NewNet(1) // its sockets buffer: a party's short frame never waits for the relay to read
	ln, err := n.Listen("relay:80")
	if err != nil {
		t.Fatal(err)
	}
	rv, cl, _ := carrierRelayOn(t, DefaultLimits, nil, ln, n.Dial)
	w := &waiting{t: t, ctx: ctx, rv: rv, ps: [2]*phone{newPhone(cl, plain), newPhone(cl, plain)}, sch: make(chan res, 1), rch: make(chan res, 1)}
	w.smb, w.code = w.share(w.sch)
	return w
}

// share opens one more share of the sender's.
func (w *waiting) share(end chan res) (*HTTPMailbox, string) {
	w.t.Helper()
	o, err := w.ps[0].cl.Open(w.ctx, KindShare, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	mb := o.Mailbox.(*HTTPMailbox)
	w.t.Cleanup(func() { _ = mb.Close() })
	code, pw, _ := NewCode(numberOf(o))
	sd := NewSender(Secret{KindShare, o.SID, pw, FormWords}, time.Now(), nil)
	go func() { c, err := sd.Exchange(w.ctx, mb); end <- res{c, err} }()
	synctest.Wait()
	return mb, code
}

// leave pauses end i and cuts its connections.
func (w *waiting) leave(i int) {
	w.t.Helper()
	mb := [2]*HTTPMailbox{w.smb, w.rmb}[i]
	if err := mb.Park(w.ctx); err != nil {
		w.t.Fatalf("end %d could not pause: %v", i, err)
	}
	w.ps[i].suspend(suspendEnd{mb: mb})
}

// back runs end i again.
func (w *waiting) back(i int) {
	w.ps[i].frozen.Store(false)
	_ = [2]*HTTPMailbox{w.smb, w.rmb}[i].Back(w.ctx) // the share's own read says how it ended
}

// claim enters the code with its words, or other ones.
func (w *waiting) claim(right bool) error {
	num, pw, _ := ParseCode(w.code)
	for own := string(pw); !right && string(pw) == own; {
		_, pw, _ = NewCode(num)
	}
	mb, sid, err := w.ps[1].cl.ClaimChannel(w.ctx, channelOf(num))
	if err != nil {
		return err
	}
	w.t.Cleanup(func() { _ = mb.Close() })
	w.rmb = mb
	mb.PeerPaused(func(left time.Duration) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.told, w.at = append(w.told, left), append(w.at, time.Now())
	})
	go func() {
		c, err := ReceiveSession(w.ctx, mb, Secret{KindShare, sid, pw, FormWords}, nil)
		w.rch <- res{c, err}
	}()
	return nil
}

// lefts is what the claimer was told so far.
func (w *waiting) lefts() ([]time.Duration, []time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Duration(nil), w.told...), append([]time.Time(nil), w.at...)
}

// pairs: both ends pair, a word goes each way, and a pause after it is a
// sealed word's.
func (w *waiting) pairs() []suspendEnd {
	w.t.Helper()
	s, r := <-w.sch, <-w.rch
	if s.err != nil || r.err != nil {
		w.t.Fatalf("the pairing: sender %v, receiver %v", s.err, r.err)
	}
	if w.smb.Parks() && (!s.c.CanPark() || !r.c.CanPark()) {
		w.t.Fatal("a side does not know that the other one can be paused")
	}
	transfer(w.t, w.ctx, s.c, r.c, 4, nil)
	transfer(w.t, w.ctx, r.c, s.c, 4, nil)
	return []suspendEnd{{s.c, w.smb}, {r.c, w.rmb}}
}

// eachCarrier runs f in a bubble on carriers that resume the hop and on ones
// that do not.
func eachCarrier(t *testing.T, f func(t *testing.T, ctx context.Context, plain bool)) {
	t.Helper()
	for _, plain := range []bool{false, true} {
		t.Run(fmt.Sprintf("plain=%v", plain), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
				defer cancel()
				f(t, ctx, plain)
			})
		})
	}
}

// TestCodeStaysGoodWhilePaused: the code entered while the sender is away is
// taken; the claimer hears at once that the sender is paused and for how long
// at most; when the sender is back the two pair by themselves, and either can
// pause again.
func TestCodeStaysGoodWhilePaused(t *testing.T) {
	t.Parallel()
	eachCarrier(t, func(t *testing.T, ctx context.Context, plain bool) {
		w := newWaiting(t, ctx, plain)
		w.leave(0)
		sleepIn(3 * time.Minute)
		at := time.Now()
		if err := w.claim(true); err != nil {
			t.Fatalf("the code: %v", err)
		}
		sleepIn(time.Second)
		told, when := w.lefts()
		if len(told) != 1 || told[0] < 7*time.Minute-time.Second || told[0] > 7*time.Minute || when[0].Sub(at) > 100*time.Millisecond {
			t.Fatalf("told %v at %v, want 7m at once (%v)", told, when, at)
		}
		if left := w.rmb.PauseLeft(); left < 6*time.Minute+58*time.Second || left > 7*time.Minute {
			t.Fatalf("the pause lasts %v more", left)
		}
		sleepIn(6 * time.Minute) // past the 45 s, the 60 s and the 20 s of the pairing
		w.back(0)
		at = time.Now()
		e := w.pairs()
		if d := time.Since(at); d > time.Second {
			t.Fatalf("they paired %v after the sender's return", d)
		}
		if told, _ := w.lefts(); len(told) != 2 || told[1] != 0 {
			t.Fatalf("told %v, want the pause, then its end", told)
		}
		if err := w.smb.Park(ctx); !errors.Is(err, ErrPairing) { // a pause is a sealed word's to say now
			t.Fatalf("an unsealed pause after the pairing was answered %v, want ErrPairing", err)
		}
		w.rmb.peerPaused(5 * time.Minute) // a relay that says so on its own
		if left := w.rmb.PauseLeft(); left != 0 {
			t.Fatalf("the relay's word alone pauses a paired share for %v", left)
		}
		for me := range 2 {
			if err := e[me].c.Park(ctx); err != nil {
				t.Fatal(err)
			}
			wantWord(t, ctx, e[1-me], parkWord)
			w.ps[me].suspend(e[me])
			sleepIn(2 * time.Minute)
			w.ps[me].frozen.Store(false)
			if err := e[me].c.Back(ctx); err != nil {
				t.Fatal(err)
			}
			wantWord(t, ctx, e[1-me], backWord)
		}
		transfer(t, ctx, e[0].c, e[1].c, 4, nil)
	})
}

// TestCodeStaysGoodAfterThePause: a sender that came back before anybody
// entered the code waits for its receiver as ever, and nobody hears of the
// pause.
func TestCodeStaysGoodAfterThePause(t *testing.T) {
	t.Parallel()
	eachCarrier(t, func(t *testing.T, ctx context.Context, plain bool) {
		w := newWaiting(t, ctx, plain)
		for range 2 {
			w.leave(0)
			sleepIn(3 * time.Minute)
			w.back(0)
			sleepIn(time.Minute)
		}
		if err := w.claim(true); err != nil {
			t.Fatalf("the code: %v", err)
		}
		w.pairs()
		for _, left := range w.told {
			if left != 0 {
				t.Fatalf("told of a pause of %v", left)
			}
		}
	})
}

// TestClaimedLateInThePause: the code is entered in its last minute; a sender
// that comes back after the code's 10 minutes finds the claim, not an expired
// code.
func TestClaimedLateInThePause(t *testing.T) {
	t.Parallel()
	eachCarrier(t, func(t *testing.T, ctx context.Context, plain bool) {
		w := newWaiting(t, ctx, plain)
		sleepIn(5 * time.Minute)
		w.leave(0)
		sleepIn(4*time.Minute + 30*time.Second)
		if err := w.claim(true); err != nil {
			t.Fatalf("the code: %v", err)
		}
		sleepIn(3 * time.Minute)
		w.back(0)
		w.pairs()
	})
}

// TestPausedCodeTenMinutes: a sender away for longer than ParkFor ends the
// share at both, each told why, and the relay holds nothing of it.
func TestPausedCodeTenMinutes(t *testing.T) {
	t.Parallel()
	eachCarrier(t, func(t *testing.T, ctx context.Context, plain bool) {
		w := newWaiting(t, ctx, plain)
		sleepIn(5 * time.Minute)
		w.leave(0)
		at := time.Now()
		sleepIn(4 * time.Minute)
		if err := w.claim(true); err != nil {
			t.Fatalf("the code: %v", err)
		}
		if r := <-w.rch; !errors.Is(r.err, ErrPauseOver) {
			t.Fatalf("the claimer read %v, want ErrPauseOver", r.err)
		}
		if d := time.Since(at); d < ParkFor-time.Second || d > ParkFor+3*sweepTick {
			t.Fatalf("the pause ended after %v, want %v", d, ParkFor)
		}
		sleepIn(time.Minute)
		w.back(0)
		if s := <-w.sch; !errors.Is(s.err, ErrPauseOver) {
			t.Fatalf("the sender read %v, want ErrPauseOver", s.err)
		}
		w.holdsNothing()
	})
}

func (w *waiting) holdsNothing() {
	w.t.Helper()
	w.rv.mu.Lock()
	defer w.rv.mu.Unlock()
	if n := len(w.rv.byTok); n != 0 {
		w.t.Errorf("the relay still holds %d ends", n)
	}
	for src, h := range w.rv.heldBy {
		if h.parked != 0 || h.waiting != 0 {
			w.t.Errorf("%v still counts %d paused and %d waiting shares", src, h.parked, h.waiting)
		}
	}
}

// TestPauseDoesNotMoveTheCodesLife: a pause gives an unclaimed code no longer
// life: it is refused after its 10 minutes, and the sender reads that it
// expired when it is back.
func TestPauseDoesNotMoveTheCodesLife(t *testing.T) {
	t.Parallel()
	eachCarrier(t, func(t *testing.T, ctx context.Context, plain bool) {
		w := newWaiting(t, ctx, plain)
		sleepIn(5 * time.Minute)
		w.leave(0)
		sleepIn(5*time.Minute + 3*sweepTick)
		w.rv.mu.Lock()
		for src, h := range w.rv.heldBy {
			if h.parked != 0 || h.waiting != 0 {
				t.Errorf("%v still counts %d paused and %d waiting shares", src, h.parked, h.waiting)
			}
		}
		w.rv.mu.Unlock()
		if err := w.claim(true); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("an expired code was answered %v", err)
		}
		sleepIn(2 * time.Minute)
		w.back(0)
		if s := <-w.sch; !errors.Is(s.err, ErrExpired) {
			t.Fatalf("the sender read %v, want ErrExpired", s.err)
		}
		sleepIn(4 * time.Minute) // its token answers until the pause's own bound
		w.holdsNothing()
	})
}

// TestPausedCodeCostsAGuessTheSame: a wrong guess at a paused share takes the
// code, as at any: nobody answers it while the sender is away, the next claim
// is refused, the guesser's budget is charged, and the sender's own device
// judges it once.
func TestPausedCodeCostsAGuessTheSame(t *testing.T) {
	t.Parallel()
	for _, paused := range []bool{false, true} {
		t.Run(fmt.Sprintf("paused=%v", paused), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
				defer cancel()
				w := newWaiting(t, ctx, false)
				if paused {
					w.leave(0)
				}
				if err := w.claim(false); err != nil {
					t.Fatalf("a guess was answered %v before the sender judged it", err)
				}
				if paused {
					sleepIn(2 * time.Minute)
					select {
					case r := <-w.rch:
						t.Fatalf("the guess was judged while the sender was away: %v", r.err)
					default:
					}
					if err := w.claim(true); !errors.Is(err, ErrUsedOrWrong) {
						t.Fatalf("a second claim was answered %v, want ErrUsedOrWrong", err)
					}
					w.back(0)
				}
				if r := <-w.rch; !errors.Is(r.err, ErrUsedOrWrong) {
					t.Fatalf("the guesser read %v, want ErrUsedOrWrong", r.err)
				}
				if s := <-w.sch; !errors.Is(s.err, ErrWrongGuess) {
					t.Fatalf("the sender read %v, want ErrWrongGuess", s.err)
				}
				sleepIn(time.Second)
				w.rv.mu.Lock()
				src := w.rv.sourceOf(ipB)
				open, left := src.claims, src.failed.TokensAt(time.Now())
				w.rv.mu.Unlock()
				want := float64(failedClaims - 1)
				if paused {
					want-- // the second claim's
				}
				if open != 0 || left < want-0.5 || left > want+1 {
					t.Errorf("%d claims are open and %.1f failed ones are left, want 0 and %.0f", open, left, want)
				}
			})
		})
	}
}

// TestClaimerPausesToo: the person who entered the code leaves the app as
// well, to ask the sender to come back; whoever returns first, they pair.
func TestClaimerPausesToo(t *testing.T) {
	t.Parallel()
	for _, first := range []int{0, 1} {
		t.Run(fmt.Sprintf("first=%d", first), func(t *testing.T) {
			t.Parallel()
			eachCarrier(t, func(t *testing.T, ctx context.Context, plain bool) {
				w := newWaiting(t, ctx, plain)
				w.leave(0)
				sleepIn(time.Minute)
				if err := w.claim(true); err != nil {
					t.Fatal(err)
				}
				sleepIn(5 * time.Second)
				w.leave(1)
				sleepIn(3 * time.Minute)
				w.back(first)
				sleepIn(3 * time.Minute)
				w.back(1 - first)
				w.pairs()
			})
		})
	}
}

// TestClaimerPausesOnlyForAPausedSender: with the sender there the pairing
// takes a moment, and the relay holds nothing for a claimer that leaves.
func TestClaimerPausesOnlyForAPausedSender(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		w := newWaiting(t, ctx, false)
		num, _, _ := ParseCode(w.code)
		mb, _, err := w.ps[1].cl.ClaimChannel(ctx, channelOf(num))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = mb.Close() }()
		go func() { _, _ = mb.Recv(ctx) }()
		if err := mb.Park(ctx); !errors.Is(err, ErrParkFull) {
			t.Fatalf("Park said %v, want a refusal", err)
		}
		if err := mb.Back(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

// TestClaimerCancelsWhileTheSenderIsAway: the sender reads it when it is
// back.
func TestClaimerCancelsWhileTheSenderIsAway(t *testing.T) {
	t.Parallel()
	eachCarrier(t, func(t *testing.T, ctx context.Context, plain bool) {
		w := newWaiting(t, ctx, plain)
		w.leave(0)
		if err := w.claim(true); err != nil {
			t.Fatal(err)
		}
		sleepIn(time.Minute)
		if err := w.rmb.Send(ctx, Frame{FrameClose, []byte(ReasonCancelled)}); err != nil {
			t.Fatal(err)
		}
		_ = w.rmb.Close()
		sleepIn(5 * time.Minute)
		w.back(0)
		if s := <-w.sch; !errors.Is(s.err, ErrCancelled) {
			t.Fatalf("the sender read %v, want ErrCancelled", s.err)
		}
		sleepIn(time.Second)
		w.holdsNothing()
	})
}

// TestUnclaimedPausesCapped: a source's paused shares that nobody claimed
// count under its cap; at the cap one more is refused, and a paired share
// takes the oldest one's place, whose sender reads why. A claimed one keeps
// its place.
func TestUnclaimedPausesCapped(t *testing.T) {
	t.Parallel()
	for _, claimed := range []bool{false, true} {
		t.Run(fmt.Sprintf("claimed=%v", claimed), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
				defer cancel()
				w := newWaiting(t, ctx, false)
				w.rv.lim.Held = 1
				w.rv.lim.Sessions = 1000
				first, firstEnd := w.smb, w.sch
				w.leave(0)
				w.ps[0].frozen.Store(false)
				if claimed {
					if err := w.claim(true); err != nil {
						t.Fatal(err)
					}
				}
				w.rv.lim.Held = 100 // more shares may wait, one may pause
				w.sch = make(chan res, 1)
				w.smb, w.code = w.share(w.sch)
				w.rv.lim.Held = 1
				if err := w.smb.Park(ctx); !errors.Is(err, ErrParkFull) {
					t.Fatalf("one more pause was answered %v, want ErrParkFull", err)
				}
				if err := w.smb.Back(ctx); err != nil {
					t.Fatal(err)
				}
				w.rch = make(chan res, 1)
				if err := w.claim(true); err != nil {
					t.Fatal(err)
				}
				e := w.pairs()
				err := e[0].c.Park(ctx)
				if claimed {
					if !errors.Is(err, ErrParkFull) {
						t.Fatalf("the pause of a paired share was answered %v, want ErrParkFull: the other one is claimed", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("the pause of a paired share was answered %v, want an unclaimed one's place", err)
				}
				_ = first.Back(ctx)
				if s := <-firstEnd; !errors.Is(s.err, ErrParkFull) {
					t.Fatalf("the share that gave its place up read %v, want ErrParkFull", s.err)
				}
			})
		})
	}
}

// TestToldAgainBuysNoTime: a relay that says again and again that the sender
// is paused holds a claimer for ParkFor in all.
func TestToldAgainBuysNoTime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Hour)
		defer cancel()
		w := newWaiting(t, ctx, false)
		w.leave(0)
		if err := w.claim(true); err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			for {
				sleepIn(time.Minute)
				select {
				case <-stop:
					return
				default:
				}
				w.rv.mu.Lock()
				b := w.rv.byTok[w.rmb.tok]
				if b != nil {
					b.b.pause.until[0] = time.Now().Add(ParkFor)
					b.b.pause.gen[0]++
					w.rv.fix(b.b)
					b.b.signal()
				}
				w.rv.mu.Unlock()
			}
		}()
		if r := <-w.rch; !errors.Is(r.err, ErrPauseOver) {
			t.Fatalf("the claimer read %v, want ErrPauseOver", r.err)
		}
		if d := time.Since(at); d > ParkFor+time.Second {
			t.Fatalf("it waited %v, want %v at most", d, ParkFor)
		}
	})
}

// TestPausedWithAnOlderSide: with a relay that holds no pause the sender
// cannot say one, and a side whose pairing carried no mark is never paused.
func TestPausedWithAnOlderSide(t *testing.T) {
	t.Parallel()
	t.Run("relay", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
			defer cancel()
			w := newWaiting(t, ctx, false)
			w.smb.parks = false // its open's answer said nothing
			if err := w.smb.Park(ctx); !errors.Is(err, errNoPark) {
				t.Fatalf("Park said %v, want errNoPark", err)
			}
			if err := w.claim(true); err != nil {
				t.Fatal(err)
			}
			w.pairs()
		})
	})
	for _, ad := range [][]byte{nil, {7, 0, 1, 9}, {extPark}, {9, 0, 200, extPark, 0, 0}} {
		if adParks(ad) {
			t.Errorf("%v reads as a side that knows a pause", ad)
		}
	}
	for _, ad := range [][]byte{adPark(KindShare), append([]byte{7, 0, 1, 9}, adPark(KindShare)...)} {
		if !adParks(ad) {
			t.Errorf("%v does not read as a side that knows a pause", ad)
		}
	}
	if adParks(adPark(KindPair)) {
		t.Error("a pairing's PAKE carries the mark of a share's pause")
	}
}
