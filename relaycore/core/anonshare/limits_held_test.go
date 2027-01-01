// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestHeldCap: one source has at most Limits.Held senders waiting for a
// receiver; past it an open is refused before anything is spent, another
// source is served, and a wait that ends, by a claim or with its session,
// gives its place back. A claim is never counted to its source.
func TestHeldCap(t *testing.T) {
	t.Parallel()
	lim := testLimits
	lim.Held = 3
	r := NewRendezvous(lim, newClock().now)
	open := func(who int) Opened {
		t.Helper()
		o, err := r.Open(KindShare, ip(who), 0)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	full := func(what string) {
		t.Helper()
		spent := r.sourceOf(ip(1)).opens.TokensAt(r.now())
		_, err := r.Open(KindShare, ip(1), 0)
		wantRefusal(t, what, err, "this network", "at most 3", "share again")
		if left := r.sourceOf(ip(1)).opens.TokensAt(r.now()); left != spent {
			t.Fatalf("%s: the refusal took %v of the source's shares an hour", what, spent-left)
		}
	}
	for range 10 { // received by source 1, and no sender of it waits
		if _, _, err := r.ClaimChannel(open(2).Channel, At{}, ip(1)); err != nil {
			t.Fatal(err)
		}
	}
	a, b, c := open(1), open(1), open(1)
	full("a fourth sender waiting")
	// Each way a wait ends lets one more sender wait, and only one.
	if _, _, err := r.ClaimChannel(a.Channel, At{}, ip(1)); err != nil {
		t.Fatalf("a receiver of the full source: %v", err)
	}
	open(1)
	full("after a claim")
	if _, _, err := r.ClaimForwarded(&Claim{Channel: b.Channel, W: &ThisWire, ID: make([]byte, 16)}); err != nil {
		t.Fatalf("a forwarded claim: %v", err)
	}
	open(1)
	full("after a claim another relay forwarded")
	bye := Frame{Kind: FrameClose, Body: []byte(ReasonCancelled)}
	if err := c.Mailbox.Send(context.Background(), bye); err != nil {
		t.Fatal(err)
	}
	open(1)
	full("after a sender left")
	if err := a.Mailbox.Send(context.Background(), bye); err != nil {
		t.Fatal(err)
	}
	full("after a received share ended: it did not wait")
	r.mu.Lock()
	for len(r.due) > r.held {
		for _, x := range r.due {
			if !x.freed {
				r.free(x, "test", nil)
				break
			}
		}
	}
	left := len(r.heldBy)
	r.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d sources still counted once every session ended", left)
	}
}

// TestOpenedCap: the live shares one source opened, received ones too, are
// at most a third of the relay's sessions; past it an open is refused, a
// receiver of that source is not, and an ended share gives its place back.
func TestOpenedCap(t *testing.T) {
	t.Parallel()
	lim := testLimits
	lim.Sessions, lim.Held = 30, 3
	r := NewRendezvous(lim, newClock().now)
	var first Opened
	for i := range 10 {
		o, err := r.Open(KindShare, ip(1), 0)
		if err != nil {
			t.Fatalf("share %d: %v", i+1, err)
		}
		if i == 0 {
			first = o
		}
		if _, _, err := r.ClaimChannel(o.Channel, At{}, ip(2)); err != nil {
			t.Fatal(err)
		}
	}
	_, err := r.Open(KindShare, ip(1), 0)
	wantRefusal(t, "an eleventh live share", err, "this network", "at most 10", "share again")
	o, err := r.Open(KindShare, ip(3), 0)
	if err != nil {
		t.Fatalf("another source: %v", err)
	}
	if _, _, err := r.ClaimChannel(o.Channel, At{}, ip(1)); err != nil {
		t.Fatalf("a receiver of the full source: %v", err)
	}
	_ = first.Mailbox.Send(context.Background(), Frame{Kind: "TUNNEL"}) // refused: the share ends
	if _, err := r.Open(KindShare, ip(1), 0); err != nil {
		t.Fatalf("once a share ended: %v", err)
	}
}

// TestHeldCapPastAnHoursShares: a source that starts shares as fast as its
// hourly budget lets it, each open or claimed an hour with nothing moving
// (the longest a share that is not transferring lives), is refused by that
// budget only, never by Held or the cap on its live shares.
func TestHeldCapPastAnHoursShares(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	most, claimers := 0, 0
	for at := time.Duration(0); at < 5*time.Hour; at += 10 * time.Second {
		for {
			o, err := r.Open(KindShare, ipA, 0)
			if err != nil {
				if left := r.sourceOf(ipA).opens.TokensAt(clk.now()); left >= 1 || !errors.Is(err, ErrBudget) {
					t.Fatalf("at %v, holding %+v, with %.1f shares left this hour: %v", at, r.heldBy[sourceKey(ipA)], left, err)
				}
				break
			}
			s := o.Mailbox.(*RelayEnd)
			s.Attach()
			claimers++
			rv, _, err := r.ClaimChannel(o.Channel, At{}, ip(claimers))
			if err != nil {
				t.Fatal(err)
			}
			rv.Attach()
			confirm(t, s, rv)
			most = max(most, r.heldBy[sourceKey(ipA)].opened)
		}
		clk.add(10 * time.Second)
		r.Sweep()
	}
	if most <= DefaultLimits.PerHour || most >= DefaultLimits.opened() {
		t.Fatalf("the source had at most %d live shares", most)
	}
	t.Logf("the source had at most %d live shares of %d", most, DefaultLimits.opened())
}

// TestHeldCapSmallRelay: on a relay of few sessions one source holds at
// most a quarter of them waiting, and always a share beside one waiting.
func TestHeldCapSmallRelay(t *testing.T) {
	t.Parallel()
	for sessions, want := range map[int]int{400: 60, 176: 44, 9: 2, 1: 2} {
		if got := (Limits{Sessions: sessions, Held: 60}).held(); got != want {
			t.Errorf("%d sessions: %d senders waiting a source, want %d", sessions, got, want)
		}
	}
	lim := DefaultLimits
	lim.Sessions = 1
	r := NewRendezvous(lim, newClock().now)
	paired(t, r)
	o, err := NewRendezvous(lim, newClock().now).Open(KindShare, ipA, 0)
	if err != nil || o.Channel == 0 {
		t.Fatal(err)
	}
}

// TestReportBounds: an end's REPORTs past the first are dropped and the
// share goes on, up to maxReports; one more, or one over maxReport bytes,
// ends it.
func TestReportBounds(t *testing.T) {
	t.Parallel()
	bg := context.Background()
	body := make([]byte, maxReport)
	for name, last := range map[string]Frame{
		"one too many": {FrameReport, body},
		"too long":     {FrameReport, append(body[:maxReport:maxReport], 0)},
	} {
		r := NewRendezvous(testLimits, newClock().now)
		s, rv := paired(t, r)
		n := maxReports
		if name == "too long" {
			n = 1
		}
		for range n {
			if err := s.Send(bg, Frame{FrameReport, body}); err != nil {
				t.Fatalf("%s: a REPORT within the bounds: %v", name, err)
			}
		}
		if err := rv.Send(bg, Frame{FrameReport, body}); err != nil {
			t.Fatalf("%s: the other end's REPORT: %v", name, err)
		}
		if err := s.Send(bg, last); !errors.Is(err, errFrame) || r.Len() != 0 {
			t.Fatalf("%s: %v, %d sessions, want the share ended", name, err, r.Len())
		}
	}
}
