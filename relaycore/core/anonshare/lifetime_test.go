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

// attachedPair is paired with both ends attached (never abandoned as
// detached), and a step that moves one record through the relay: sent,
// taken, and the one before it written (RelayEnd.written: progress).
func attachedPair(t *testing.T, r *Rendezvous) (s, rv *RelayEnd, move func(f Frame)) {
	t.Helper()
	s, rv = paired(t, r)
	t.Cleanup(s.Attach())
	t.Cleanup(rv.Attach())
	ctx := context.Background()
	return s, rv, func(f Frame) {
		t.Helper()
		if err := s.Send(ctx, f); err != nil {
			t.Fatal(err)
		}
		if _, err := rv.Recv(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// expiredNow: the relay freed the share and its receiver end reads
// ErrExpired.
func expiredNow(t *testing.T, r *Rendezvous, rv *RelayEnd, what string) {
	t.Helper()
	r.Sweep()
	ctx, cancel := short()
	defer cancel()
	if _, err := rv.Recv(ctx); !errors.Is(err, ErrExpired) || r.Len() != 0 {
		t.Fatalf("%s: %v, %d sessions", what, err, r.Len())
	}
}

// TestShareMovingOutlivesJoinLife (AnonShare.tla
// MovingNotExpired, QuietBounded; mutants hard-life, no-quiet): a claimed
// share that keeps moving (a record every 50 s) lives past its 1 h join
// life; once it stops, it ends claimedQuiet (2 min) after its last
// progress, not before.
func TestShareMovingOutlivesJoinLife(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(testLimits, clk.now)
		_, rv, move := attachedPair(t, r)
		const step = 50 * time.Second // under Abandon: the held record is written in time
		for el := time.Duration(0); el < Claimed+10*time.Minute; el += step {
			clk.add(step)
			move(rec())
			r.Sweep()
			if r.Len() != 1 {
				t.Fatalf("a moving share ended %v after its claim", el+step)
			}
		}
		ctx, cancel := short()
		defer cancel()
		_, _ = rv.Recv(ctx) // the last record written: progress, nothing held
		clk.add(claimedQuiet - time.Second)
		r.Sweep()
		if r.Len() != 1 {
			t.Fatal("a share past its join life ended before claimedQuiet without progress")
		}
		clk.add(2 * time.Second)
		expiredNow(t, r, rv, "quiet past its join life")
	})
}

// TestShareSmallFramesNotProgress (mutant refresh-always):
// the parties' small frames on their own timers (a RESUME and its CUMACK
// every 10 s) move no record: past its join life such a share ends.
func TestShareSmallFramesNotProgress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(testLimits, clk.now)
		_, rv, move := attachedPair(t, r)
		for el := time.Duration(0); el < Claimed-10*time.Second; el += 10 * time.Second {
			clk.add(10 * time.Second)
			move(Frame{FrameWord, append([]byte(nil), make([]byte, 120)...)})
		}
		ctx, cancel := short()
		defer cancel()
		_, _ = rv.Recv(ctx)
		clk.add(20 * time.Second)
		expiredNow(t, r, rv, "small frames only, past its join life")
	})
}

// TestShareLifeCap (AnonShare.tla CapDue, ExpiryBounded;
// mutant no-cap): a share moving all along still ends 24 h after its claim.
func TestShareLifeCap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(testLimits, clk.now)
		_, rv, move := attachedPair(t, r)
		const step = 50 * time.Second
		el := time.Duration(0)
		for ; el+step < claimedLife; el += step {
			clk.add(step)
			move(rec())
		}
		r.Sweep()
		if r.Len() != 1 {
			t.Fatalf("a moving share ended %v after its claim", el)
		}
		clk.add(claimedLife - el + time.Second)
		expiredNow(t, r, rv, "24 h after its claim")
	})
}
