// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// openAt opens a share at source who.
func openAt(t *testing.T, r *Rendezvous, who int) Opened {
	t.Helper()
	o, err := r.Open(KindShare, ip(who), 0)
	if err != nil {
		t.Fatalf("an open at source %d: %v", who, err)
	}
	return o
}

// pairAt receives o at source 1 to the sender's confirmation.
func pairAt(t *testing.T, r *Rendezvous, o Opened) {
	t.Helper()
	rv, _, err := r.ClaimChannel(o.Channel, At{}, ip(1))
	if err != nil {
		t.Fatalf("a receiver with a valid code was refused: %v", err)
	}
	confirm(t, o.Mailbox, rv)
}

// free is a channel no share has.
func free(r *Rendezvous) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch := 1
	for r.byCh[ch] != nil {
		ch++
	}
	return ch
}

// TestReceivesAreFree: at the default limits one address that spent its
// opens this hour still receives, 120 shares in the same hour: a claim that
// pairs is charged to neither budget.
func TestReceivesAreFree(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(DefaultLimits, newClock().now)
	for range DefaultLimits.PerHour {
		openAt(t, r, 1)
	}
	_, err := r.Open(KindShare, ip(1), 0)
	wantRefusal(t, "an open past the hour's", err, "this network started 30 shares", "share again")
	for i := range 120 {
		pairAt(t, r, openAt(t, r, 2+i/DefaultLimits.PerHour))
	}
}

// TestFailedClaimsRefusedBeforeLookup: 120 junk claims from one address
// leave its receivers alone until the budget of failed claims is spent;
// from then on every claim from there gets one answer, a live code's as an
// unknown one's, and burns nothing. It comes back with the hour, and no
// other address feels it.
func TestFailedClaimsRefusedBeforeLookup(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	n := DefaultLimits.FailedClaims
	for i := range n {
		pairAt(t, r, openAt(t, r, 2+i/20))
		if _, _, err := r.ClaimChannel(free(r), At{}, ip(1)); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("junk claim %d: %v, want it looked up and unknown", i+1, err)
		}
	}
	live := openAt(t, r, 9)
	var said string
	for i := range 120 - n {
		ch := free(r)
		if i%2 == 0 {
			ch = live.Channel
		}
		_, _, err := r.ClaimChannel(ch, At{}, ip(1))
		wantRefusal(t, "a claim past the failed ones", err, "this network entered too many share codes", "at most 30", "wait 2 minutes, then enter the code again")
		if said == "" {
			said = err.Error()
		}
		if err.Error() != said {
			t.Fatalf("the refusal tells a live code from an unknown one: %q, %q", said, err)
		}
	}
	openAt(t, r, 1) // the opens' budget is another
	if _, _, err := r.ClaimChannel(live.Channel, At{}, ip(3)); err != nil {
		t.Fatalf("a refused claim burned the code: %v", err)
	}
	clk.add(2 * time.Minute)
	pairAt(t, r, openAt(t, r, 9))
}

// TestUnpairedClaimIsFailed: a claim that burned a live code counts as
// failed until the sender confirms its words, so claims at once pass no
// budget; the confirmation makes it free, any other end spends it.
func TestUnpairedClaimIsFailed(t *testing.T) {
	t.Parallel()
	bg := context.Background()
	lim := testLimits
	lim.FailedClaims = 1
	claim := func(r *Rendezvous, o Opened) (*RelayEnd, error) {
		e, _, err := r.ClaimChannel(o.Channel, At{}, ip(1))
		return e, err
	}
	for name, c := range map[string]struct {
		end  func(r *Rendezvous, clk *clock, s, rv Mailbox)
		free bool
	}{
		"confirmed": {free: true, end: func(_ *Rendezvous, _ *clock, s, rv Mailbox) { confirm(t, s, rv) }},
		"the receiver's word alone": {end: func(_ *Rendezvous, _ *clock, s, rv Mailbox) {
			_ = rv.Send(bg, Frame{FramePAKE, make([]byte, 33)})
			_, _ = s.Recv(bg)
			_ = rv.Send(bg, Frame{FrameConfirm, make([]byte, 32)})
		}},
		"never confirmed": {end: func(r *Rendezvous, clk *clock, _, _ Mailbox) { clk.add(Handshake + time.Second); r.Sweep() }},
		"cancelled": {end: func(_ *Rendezvous, _ *clock, _, rv Mailbox) {
			_ = rv.Send(bg, Frame{FrameClose, []byte(ReasonCancelled)})
		}},
	} {
		clk := newClock()
		r := NewRendezvous(lim, clk.now)
		a, b := openAt(t, r, 2), openAt(t, r, 2)
		rv, err := claim(r, a)
		if err != nil {
			t.Fatal(err)
		}
		_, err = claim(r, b)
		wantRefusal(t, name+": a second claim while the first is not known to pair", err, "at most 1")
		c.end(r, clk, a.Mailbox, rv)
		if _, err = claim(r, b); (err == nil) != c.free {
			t.Errorf("%s: the next claim: %v, want it free: %v", name, err, c.free)
		}
	}
}

// TestWrongWordsAreFailed: a real handshake with the wrong words, a guess,
// spends the budget.
func TestWrongWordsAreFailed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lim := testLimits
		lim.FailedClaims = 1
		r := NewRendezvous(lim, nil)
		o := openAt(t, r, 2)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		sent := make(chan error, 1)
		go func() {
			_, err := NewSender(Secret{KindShare, o.SID, []byte("memory-toast-beyond"), FormWords}, time.Now(), time.Now).Exchange(ctx, o.Mailbox)
			sent <- err
		}()
		mb, sid, err := r.ClaimChannel(o.Channel, At{}, ip(1))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReceiveSession(ctx, mb, Secret{KindShare, sid, []byte("memory-toast-toast"), FormWords}, time.Now); err == nil {
			t.Fatal("wrong words paired")
		}
		if err := <-sent; err == nil {
			t.Fatal("the sender took wrong words")
		}
		_, _, err = r.ClaimChannel(openAt(t, r, 2).Channel, At{}, ip(1))
		wantRefusal(t, "a claim after a wrong guess", err, "at most 1", "enter the code again")
	})
}

// TestWireMissIsFailed: a claim refused for its wire version spends the
// budget on either side's account: it told a live channel from a free one.
func TestWireMissIsFailed(t *testing.T) {
	t.Parallel()
	for name, w := range map[string]Wire{
		"the claimer is older": {ThisWire.Lo - 1, ThisWire.Lo - 1},
		"the opener is older":  {ThisWire.Hi + 1, ThisWire.Hi + 1},
	} {
		lim := testLimits
		lim.FailedClaims = 1
		r := NewRendezvous(lim, newClock().now)
		if _, _, err := r.ClaimChannelWire(openAt(t, r, 2).Channel, At{}, ip(1), w); !errors.Is(err, ErrUpdate) && !errors.Is(err, ErrPeerUpdate) {
			t.Fatalf("%s: %v", name, err)
		}
		_, _, err := r.ClaimChannel(openAt(t, r, 2).Channel, At{}, ip(1))
		wantRefusal(t, name, err, "at most 1")
	}
}
