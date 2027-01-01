// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"testing"
	"time"
)

// stalledPair is a paired session whose sender's record waits for a
// receiver that never reads (both ends attached).
func stalledPair(t *testing.T, r *Rendezvous) (s, rv *RelayEnd) {
	t.Helper()
	s, rv = paired(t, r)
	t.Cleanup(s.Attach())
	t.Cleanup(rv.Attach())
	if err := s.Send(context.Background(), rec()); err != nil {
		t.Fatal(err)
	}
	return s, rv
}

// TestStalledCapClosesOldest: past Limits.Stalled stalled transfers the
// relay closes the oldest stalled one, both ends told the budget's text;
// the others live (EvictRelay; mutants no-evict, evict-newest).
func TestStalledCapClosesOldest(t *testing.T) {
	t.Parallel()
	clk := newClock()
	lim := testLimits
	lim.Stalled = 2
	r := NewRendezvous(lim, clk.now)
	var ends [3][2]*RelayEnd
	for i := range ends {
		ends[i][0], ends[i][1] = stalledPair(t, r)
		clk.add(time.Second)
	}
	clk.add(StallAfter)
	r.Sweep()
	if n := r.Len(); n != 2 {
		t.Fatalf("%d sessions after the sweep, want 2 (cap 2 of 3 stalled)", n)
	}
	if n := r.stalls.Len(); n != 2 {
		t.Fatalf("%d held ends tracked after the eviction, want 2 (the closed one's freed)", n)
	}
	bg := context.Background()
	if _, err := ends[0][1].Recv(bg); !errors.Is(err, errEvicted) || !errors.Is(err, ErrBudget) {
		t.Fatalf("oldest stalled receiver: %v, want %v", err, errEvicted)
	}
	if err := ends[0][0].Send(bg, rec()); !errors.Is(err, errEvicted) {
		t.Fatalf("oldest stalled sender: %v, want %v", err, errEvicted)
	}
	for i := 1; i < 3; i++ {
		_, err := ends[i][1].Recv(bg)
		if err != nil {
			t.Fatalf("session %d (newer) closed: %v", i, err)
		}
	}
	if got := endOf(EndFrame(errEvicted).Body); got.Error() != errEvicted.Error() || !errors.Is(got, ErrBudget) {
		t.Fatalf("END of an eviction reads back as %v", got)
	}
}

// TestFlowingNotEvicted: a transfer whose record waited less than
// StallAfter is not stalled, whatever the cap (mutant evict-flowing).
func TestFlowingNotEvicted(t *testing.T) {
	t.Parallel()
	clk := newClock()
	lim := testLimits
	lim.Stalled = 1
	r := NewRendezvous(lim, clk.now)
	stalledPair(t, r)
	clk.add(StallAfter)
	stalledPair(t, r) // its record waits 0 s: flowing
	clk.add(StallAfter - time.Second)
	r.Sweep()
	if n := r.Len(); n != 2 {
		t.Fatalf("%d sessions, want 2: one stalled (at the cap) and one flowing", n)
	}
}

// TestProgressRestartsStall: a transfer that made progress stalls anew
// from then, so the transfers that stalled before it go first
// (mutant no-retrack).
func TestProgressRestartsStall(t *testing.T) {
	t.Parallel()
	clk := newClock()
	lim := testLimits
	lim.Stalled = 2
	r := NewRendezvous(lim, clk.now)
	bg := context.Background()
	as, arv := stalledPair(t, r)
	clk.add(time.Second)
	_, brv := stalledPair(t, r)
	clk.add(time.Second)
	stalledPair(t, r)
	clk.add(time.Second)
	_, err := arv.Recv(bg) // A moves on, then stalls again: the newest
	if err != nil {
		t.Fatal(err)
	}
	if err := as.Send(bg, rec()); err != nil {
		t.Fatal(err)
	}
	clk.add(StallAfter)
	r.Sweep()
	if _, err := brv.Recv(bg); !errors.Is(err, errEvicted) {
		t.Fatalf("B, the oldest stalled: %v, want %v", err, errEvicted)
	}
	if _, err := arv.Recv(bg); err != nil {
		t.Fatalf("A, stalled last: %v", err)
	} else {
	}
}

// TestStalledCapCountsConnections: the cap counts stalled connections,
// not shares: a share whose receiver stalled on 4 attached streams (one
// per stripe) counts 4, so with a cap of 4 an older 1-stream stalled
// share is closed and the 4-stripe one lives; a newer stalled share then
// closes the 4-stripe one, the oldest. Each share is still one session
// against Limits.Sessions (mutant stall-per-share: a share counts once).
func TestStalledCapCountsConnections(t *testing.T) {
	t.Parallel()
	clk := newClock()
	lim := testLimits
	lim.Stalled = 4
	lim.Sessions = 2
	r := NewRendezvous(lim, clk.now)
	bg := context.Background()
	_, arv := stalledPair(t, r)
	clk.add(time.Second)
	bs, brv := paired(t, r) // admitted: 2 sessions, the striped one counted once
	t.Cleanup(bs.Attach())
	for range 4 {
		t.Cleanup(brv.Attach())
	}
	if err := bs.Send(bg, rec()); err != nil {
		t.Fatal(err)
	}
	clk.add(StallAfter)
	r.Sweep()
	if _, err := arv.Recv(bg); !errors.Is(err, errEvicted) {
		t.Fatalf("the older 1-stream stalled share with a 4-stripe one (5 connections, cap 4): %v, want %v", err, errEvicted)
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("%d sessions, want 1: the 4-stripe stalled share at the cap", n)
	}
	_, crv := stalledPair(t, r)
	clk.add(StallAfter)
	r.Sweep()
	if _, err := brv.Recv(bg); !errors.Is(err, errEvicted) {
		t.Fatalf("the 4-stripe share, oldest stalled with a newer one (5 connections, cap 4): %v, want %v", err, errEvicted)
	}
	_, err := crv.Recv(bg)
	if err != nil {
		t.Fatalf("the newest stalled share closed: %v", err)
	}
}
