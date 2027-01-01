// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// tells is the notices a carrier of end e owes now, in order, with told
// as that carrier's state (r.mu taken here).
func tells(e *RelayEnd, told *peerTold) []Notice {
	e.r.mu.Lock()
	defer e.r.mu.Unlock()
	var ns []Notice
	for {
		f, ok := e.peerTell(told)
		if !ok {
			return ns
		}
		ns = append(ns, Notice(f.Body[0]))
	}
}

// TestPeerTellEveryChange (spec/ShareGone.tla Tell; mutant peer-coalesce):
// a carrier is told the other end's state first (once it attached at
// all: one still dialling its first carrier is not told), then each change; a
// re-attach between two looks is told even when the other end is
// detached again by then (attached, then detached): a quick break never
// hides it, or this side's timer would run on from the first detach.
func TestPeerTellEveryChange(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(DefaultLimits, nil)
	o, err := r.Open(KindPair, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	snd := r.End(o.Token)
	var told peerTold
	if ns := tells(snd, &told); len(ns) != 0 {
		t.Fatalf("before the claim: told %v, want nothing (no peer yet)", ns)
	}
	rcv, err := r.ClaimSID(o.SID, ipB)
	if err != nil {
		t.Fatal(err)
	}
	if ns := tells(snd, &told); len(ns) != 0 {
		t.Fatalf("claimed, no receiver carrier yet: told %v, want nothing (it has not left: it never came)", ns)
	}
	detach := rcv.Attach()
	if ns := tells(snd, &told); len(ns) != 1 || ns[0] != NoticePeerAttached {
		t.Fatalf("receiver attached: told %v, want [attached]", ns)
	}
	if ns := tells(snd, &told); len(ns) != 0 {
		t.Fatalf("no change: told %v, want nothing", ns)
	}
	detach()
	if ns := tells(snd, &told); len(ns) != 1 || ns[0] != NoticePeerDetached {
		t.Fatalf("receiver detached: told %v, want [detached]", ns)
	}
	rcv.Attach()() // a quick break: attached and detached again between two looks
	if ns := tells(snd, &told); len(ns) != 2 || ns[0] != NoticePeerAttached || ns[1] != NoticePeerDetached {
		t.Fatalf("re-attached and detached again: told %v, want [attached detached]", ns)
	}
	var fresh peerTold // a new carrier of the sender's end: the state first
	if ns := tells(snd, &fresh); len(ns) != 1 || ns[0] != NoticePeerDetached {
		t.Fatalf("a new carrier: told %v, want [detached]", ns)
	}
}

// goneRun opens a pair on TCP carriers, cuts the receiver's carrier with
// its next carrier answered only after redial (none: never: the receiver
// killed, its process gone) and returns how long after the cut the
// sender's Recv ended and its error; a REC the sender sends after the
// receiver is back must arrive.
func goneRun(t *testing.T, redial time.Duration) (time.Duration, error) {
	t.Helper()
	qr := newQUICRelay(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	snd, rcv := rawPair(ctx, t, qr)
	sleepIn(time.Second) // both carriers up, the sender told attached
	start := time.Now()
	if redial == 0 {
		_ = rcv.Close() // killed: its connections end, no CLOSE goes
	} else {
		qr.slow.Store(int64(redial))
		if !cutNow(rcv) {
			t.Fatal("the receiver has no carrier to cut")
		}
	}
	ended := make(chan error, 1)
	go func() {
		_, err := snd.Recv(ctx)
		ended <- err
	}()
	if redial == 0 {
		err := <-ended
		return time.Since(start), err
	}
	select {
	case err := <-ended:
		return time.Since(start), err
	case <-afterIn(redial + PeerLeftAfter):
	}
	if err := snd.Send(ctx, Frame{Kind: FrameWord, Body: make([]byte, 100)}); err != nil {
		return time.Since(start), err
	}
	if _, err := rcv.Recv(ctx); err != nil {
		t.Fatalf("the re-attached receiver's Recv: %v", err)
	}
	return 0, nil
}

// TestPeerKilledEndsAtN (spec/ShareGone.tla PeerLeft, GoneByN; mutant
// peer-no-notice): a receiver killed mid-share (its carrier ends, no
// CLOSE) ends the sender with ErrPeerLeft PeerLeftAfter after the relay
// saw its carrier gone, well inside AckWait and the relay's Abandon (a
// minute each); red without the relay's notice (the sender learns it from
// the relay's close at Abandon, ErrPeerGone).
func TestPeerKilledEndsAtN(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, err := goneRun(t, 0)
		if !errors.Is(err, ErrPeerLeft) {
			t.Fatalf("the sender ended with %v after %v, want ErrPeerLeft", err, d)
		}
		if d < PeerLeftAfter || d > PeerLeftAfter+2*time.Second {
			t.Fatalf("the sender ended %v after the receiver was killed, want %v (and a little: the relay's read of the end)", d, PeerLeftAfter)
		}
	})
}

// TestPeerKilledEndsAtNReceiver: the same rule the other way: a sender
// killed mid-share ends its receiver with ErrPeerLeft at PeerLeftAfter.
func TestPeerKilledEndsAtNReceiver(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		snd, rcv := rawPair(ctx, t, qr)
		sleepIn(time.Second)
		start := time.Now()
		_ = snd.Close() // killed: its connections end, no CLOSE goes
		_, err := rcv.Recv(ctx)
		d := time.Since(start)
		if !errors.Is(err, ErrPeerLeft) {
			t.Fatalf("the receiver ended with %v after %v, want ErrPeerLeft", err, d)
		}
		if d < PeerLeftAfter || d > PeerLeftAfter+2*time.Second {
			t.Fatalf("the receiver ended %v after the sender was killed, want %v", d, PeerLeftAfter)
		}
	})
}

// TestPeerReattachBeforeNGoesOn (spec/ShareGone.tla LeftOnlyGone; mutant
// peer-no-cancel): a receiver whose carrier is cut and back after
// PeerLeftAfter - 1 s does not end the sender: the re-attach cancels its
// timer, and a record sent after N arrives. Red when the attached notice
// does not stop the timer.
func TestPeerReattachBeforeNGoesOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		if d, err := goneRun(t, PeerLeftAfter-time.Second); err != nil {
			t.Fatalf("the sender ended with %v %v after the receiver's cut, want it to go on (back at %v)", err, d, PeerLeftAfter-time.Second)
		}
	})
}

// TestPeerQuickBreaksGoOn (spec/ShareGone.tla Tell; mutant peer-coalesce
// end to end): a receiver whose carrier breaks again and again, each back
// within a second, never ends the sender, however long it lasts past N.
func TestPeerQuickBreaksGoOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		snd, rcv := rawPair(ctx, t, qr)
		ended := make(chan error, 1)
		go func() {
			_, err := snd.Recv(ctx)
			ended <- err
		}()
		qr.slow.Store(int64(500 * time.Millisecond))
		for range 3 * int(PeerLeftAfter/time.Second) {
			sleepIn(time.Second)
			cutNow(rcv)
			select {
			case err := <-ended:
				t.Fatalf("the sender ended with %v while its receiver came back each time", err)
			default:
			}
		}
		qr.slow.Store(0)
		sleepIn(time.Second)
		if err := snd.Send(ctx, Frame{Kind: FrameWord, Body: make([]byte, 100)}); err != nil {
			t.Fatal(err)
		}
		if _, err := rcv.Recv(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

// TestPeerNotYetAttachedIsNotLeft (spec/ShareGone.tla NeverLeftUnattached;
// mutant peer-never-attached): a sender whose first carrier attaches
// PeerLeftAfter + 10 s after its receiver's (a browser that throttles its
// WebSocket reconnects after a lost relay, while its new code is already
// claimed) has not left: its receiver waits, and the handshake runs once
// the carrier is up. Red when the relay tells the receiver detached for an
// end that never attached (the receiver ends with ErrPeerLeft at 20 s).
func TestPeerNotYetAttachedIsNotLeft(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		o, err := qr.cl.Open(ctx, KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		snd := o.Mailbox.(*HTTPMailbox) // no carrier until its first Recv or Send
		t.Cleanup(func() { _ = snd.Close() })
		rcv, err := qr.cl.ClaimSID(ctx, o.SID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rcv.Close() })
		if err := rcv.Send(ctx, Frame{Kind: FramePAKE, Body: make([]byte, 33)}); err != nil { // its carrier up
			t.Fatal(err)
		}
		late := PeerLeftAfter + 10*time.Second
		qr.slow.Store(int64(late)) // the sender's first carrier request answered then
		start := time.Now()
		if _, err := snd.Recv(ctx); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < late {
			t.Fatalf("the sender's carrier attached after %v, want %v", d, late)
		}
		qr.slow.Store(0)
		for _, st := range []struct {
			from, to *HTTPMailbox
			f        Frame
		}{
			{snd, rcv, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
			{rcv, snd, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
			{snd, rcv, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
		} {
			if err := st.from.Send(ctx, st.f); err != nil {
				t.Fatal(err)
			}
			if _, err := st.to.Recv(ctx); err != nil {
				t.Fatalf("the handshake after the sender's late carrier: %v", err)
			}
		}
	})
}
