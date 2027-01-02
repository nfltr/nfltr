// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// wantRefusal: err is ErrBudget and its text says each of want.
func wantRefusal(t *testing.T, what string, err error, want ...string) {
	t.Helper()
	if !errors.Is(err, ErrBudget) {
		t.Fatalf("%s: %v, want ErrBudget", what, err)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("%s: %q does not say %q", what, err, w)
		}
	}
}

// TestDefaultLimits are the design's numbers ("Limits").
func TestDefaultLimits(t *testing.T) {
	t.Parallel()
	want := Limits{Cap: 5_000_000_000, DayBytes: 10_000_000_000, PerHour: 30, FailedClaims: 30, Channels: 999, Sources: 100_000, Sessions: 400, Held: 60, Queued: 512 << 20, AppLife: time.Hour, Stalled: 100}
	if DefaultLimits != want {
		t.Fatalf("DefaultLimits = %+v, want %+v", DefaultLimits, want)
	}
}

// TestShareOverCapRefusedAtOpen: a share declared over the per-share cap
// is refused before any byte, naming the cap, its size and the next step.
func TestShareOverCapRefusedAtOpen(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(DefaultLimits, newClock().now)
	_, err := r.Open(KindShare, ipA, 6_200_000_000)
	wantRefusal(t, "6.2 GB share", err, "5 GB", "6.2 GB", "send it in parts of at most 5 GB")
	if _, err := r.Open(KindShare, ipA, 5_000_000_000); err != nil {
		t.Fatalf("a 5 GB share: %v", err)
	}
}

// TestShareRatePerIP: the 31st open an hour from one source is refused
// with the wait; another source, or the wait, is not.
func TestShareRatePerIP(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	for i := range 30 {
		if _, err := r.Open(KindShare, ipA, 0); err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
	}
	_, err := r.Open(KindShare, ipA, 0)
	wantRefusal(t, "31st open", err, "30 shares in the last hour", "wait 2 minutes, then share again")
	if _, err := r.Open(KindPair, ipB, 0); err != nil {
		t.Fatalf("another IP: %v", err)
	}
	clk.add(2 * time.Minute)
	if _, err := r.Open(KindShare, ipA, 0); err != nil {
		t.Fatalf("after the wait: %v", err)
	}
}

// TestShareIPv6CountsPer64: the addresses of one IPv6 /64 are one source.
func TestShareIPv6CountsPer64(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(Limits{Cap: 1, DayBytes: 1, PerHour: 2, Channels: 9, Sources: 9, Sessions: 99, Queued: 1 << 20}, newClock().now)
	for i := range 2 {
		if _, err := r.Open(KindPair, netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", i+1)), 0); err != nil {
			t.Fatal(err)
		}
	}
	_, err := r.Open(KindPair, netip.MustParseAddr("2001:db8::ffff"), 0)
	wantRefusal(t, "third address of one /64", err, "wait")
	if _, err := r.Open(KindPair, netip.MustParseAddr("2001:db8:0:1::1"), 0); err != nil {
		t.Fatalf("another /64: %v", err)
	}
}

// TestShareDayBudget: a source's relayed bytes a day are capped: a share
// that does not fit what is left is refused at open with the wait, one
// that runs past it is cut with the wait, and the budget refills.
func TestShareDayBudget(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		lim := Limits{Cap: 4 * MaxFrame, DayBytes: 6 * MaxFrame, PerHour: 30, Channels: 9, Sources: 9, Sessions: 99, Queued: 1 << 20}
		r := NewRendezvous(lim, clk.now)
		send := func(n int) error {
			o, err := r.Open(KindShare, ipA, int64(n*MaxFrame))
			if err != nil {
				return err
			}
			mb, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
			if err != nil {
				t.Fatal(err)
			}
			confirm(t, o.Mailbox, mb)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			go func() {
				for {
					if _, err := mb.Recv(ctx); err != nil {
						return
					}
				}
			}()
			for range n {
				if err := o.Mailbox.Send(ctx, Frame{FrameWord, make([]byte, MaxFrame)}); err != nil {
					return err
				}
			}
			return nil
		}
		if err := send(4); err != nil {
			t.Fatalf("the first 4 records: %v", err)
		}
		// Under 2 records left today (the handshake's frames count too): a
		// declared 3 is refused before any byte.
		_, err := r.Open(KindShare, ipA, 3*MaxFrame)
		wantRefusal(t, "a share over what is left today", err, "a day", "wait 5 hours, then share again")
		// A sender that declares 0 and sends 3 is cut at the third.
		err = send0(t, r, 3)
		wantRefusal(t, "a share run past the day's budget", err, "a day", "share again")
		clk.add(24 * time.Hour)
		if err := send(4); err != nil {
			t.Fatalf("the next day: %v", err)
		}
	})
}

// send0 opens a share declaring no size and sends n records.
func send0(t *testing.T, r *Rendezvous, n int) error {
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil {
		return err
	}
	mb, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	confirm(t, o.Mailbox, mb)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		for {
			if _, err := mb.Recv(ctx); err != nil {
				return
			}
		}
	}()
	for range n {
		if err := o.Mailbox.Send(ctx, Frame{FrameWord, make([]byte, MaxFrame)}); err != nil {
			return err
		}
	}
	return nil
}

// TestShareSourcesBounded: the relay remembers at most Sources sources;
// past it the least recently seen one is forgotten (its budget starts
// over: the price of bounded memory).
func TestShareSourcesBounded(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(Limits{Cap: 1, DayBytes: 1, PerHour: 1, Channels: 9, Sources: 8, Sessions: 2000, Queued: 1 << 20}, newClock().now)
	for i := range 1000 {
		ip := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		if _, err := r.Open(KindPair, ip, 0); err != nil {
			t.Fatalf("source %d: %v", i, err)
		}
		if n := r.Sources(); n > 8 {
			t.Fatalf("after %d sources the relay tracks %d, want at most 8", i+1, n)
		}
	}
	// The newest source is still remembered; the first was forgotten.
	_, err := r.Open(KindPair, netip.AddrFrom4([4]byte{10, 0, 3, 231}), 0)
	wantRefusal(t, "the newest source again", err, "wait")
	if _, err := r.Open(KindPair, netip.AddrFrom4([4]byte{10, 0, 0, 0}), 0); err != nil {
		t.Fatalf("the evicted source: %v", err)
	}
}

// TestShareCapLeavesFraming: the cap counts content, so the records of a
// share of exactly Cap bytes (AEAD tags and the transfer's framing on top,
// under 1%) pass; the cut comes past that allowance.
func TestShareCapLeavesFraming(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lim := Limits{Cap: 100 * MaxFrame, DayBytes: 1 << 30, PerHour: 30, Channels: 9, Sources: 9, Sessions: 99, Queued: 1 << 20}
		r := NewRendezvous(lim, newClock().now)
		o, err := r.Open(KindShare, ipA, lim.Cap)
		if err != nil {
			t.Fatal(err)
		}
		mb, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
		if err != nil {
			t.Fatal(err)
		}
		confirm(t, o.Mailbox, mb)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		recvErr := make(chan error, 1)
		go func() {
			for {
				if _, err := mb.Recv(ctx); err != nil {
					recvErr <- err
					return
				}
			}
		}()
		rec := make([]byte, MaxFrame) // a full record sealed: the largest REC the relay forwards
		for i := range 100 {
			if err := o.Mailbox.Send(ctx, Frame{FrameWord, rec}); err != nil {
				t.Fatalf("record %d of a share of exactly the cap: %v", i, err)
			}
		}
		err = o.Mailbox.Send(ctx, Frame{FrameWord, make([]byte, MaxFrame)})
		wantRefusal(t, "past the cap and its allowance", err, "send the rest in parts")
		// The receiver learns the same sentence, not a bare "over budget".
		wantRefusal(t, "the receiver of a cut share", <-recvErr, err.Error())
	})
}
