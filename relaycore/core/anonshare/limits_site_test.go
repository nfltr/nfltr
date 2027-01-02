// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"errors"
	"net/netip"
	"testing"
)

// site is the address of host h in network n (a /64) of site s (a /48).
func site(s, n, h byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, s, 0, n, 15: h})
}

// TestSiteCannotBurnEveryCode: a sender's 65,536 networks of one /48 fail
// siteClaims times a network's claims an hour together, not each its own:
// the codes of others that are open stay open. Another /48 is not touched, and
// claims that pair cost the site nothing.
func TestSiteCannotBurnEveryCode(t *testing.T) {
	t.Parallel()
	lim := DefaultLimits
	lim.Sessions = 2000 // the paired shares stay
	r := NewRendezvous(lim, newClock().now)
	var open []Opened
	for i := range 300 {
		open = append(open, openAt(t, r, 1+i/DefaultLimits.PerHour))
	}
	for i := range 2 * siteClaims * DefaultLimits.FailedClaims { // a real network's own receives
		o := openAt(t, r, 20+i/DefaultLimits.PerHour)
		rv, _, err := r.ClaimChannel(o.Channel, At{}, site(1, byte(i), 1))
		if err != nil {
			t.Fatalf("receive %d of a site: %v", i+1, err)
		}
		confirm(t, o.Mailbox, rv)
	}
	burned, refused := 0, 0
	for i, o := range open {
		switch _, _, err := r.ClaimChannel(o.Channel, At{}, site(1, byte(i%50), byte(i))); {
		case err == nil:
			burned++
		case errors.Is(err, ErrBudget):
			refused++
			wantRefusal(t, "a claim past the site's", err, "this network entered too many share codes", "at most 120", "enter the code again")
		default:
			t.Fatal(err)
		}
	}
	if want := siteClaims * DefaultLimits.FailedClaims; burned != want || refused != len(open)-want {
		t.Fatalf("a /48 burned %d of %d open codes, want at most %d", burned, len(open), want)
	}
	if _, _, err := r.ClaimChannel(open[len(open)-1].Channel, At{}, site(2, 0, 1)); err != nil {
		t.Fatalf("another site: %v", err)
	}
	if done, err := r.AllowClaim(site(1, 200, 1)); !errors.Is(err, ErrBudget) {
		done(true)
		t.Fatalf("a claim for another relay from the site: %v", err)
	}
	failed := 0
	for i := range len(open) { // each fails before the next
		if done, err := r.AllowClaim(site(3, byte(i%50), 1)); err == nil {
			done(true)
			failed++
		}
	}
	if want := siteClaims * DefaultLimits.FailedClaims; failed != want {
		t.Fatalf("a /48's claims failed %d times, want %d", failed, want)
	}
}

// TestSiteCannotHoldEverySession: the networks of one /48 together have at
// most siteHeld times a network's senders waiting, and at most half of the
// relay's sessions; a share that ends makes room, and the count goes with it.
func TestSiteCannotHoldEverySession(t *testing.T) {
	t.Parallel()
	lim := DefaultLimits
	r := NewRendezvous(lim, newClock().now)
	fill := func(n byte, claim bool) (os []Opened, err error) {
		for ; ; n++ {
			for range lim.PerHour {
				o, err := r.Open(KindShare, site(1, n, 1), 0)
				if err != nil {
					return os, err
				}
				os = append(os, o)
				if claim {
					if _, _, err := r.ClaimChannel(o.Channel, At{}, ip(len(os))); err != nil {
						t.Fatal(err)
					}
				}
			}
			if len(os) > lim.Sessions {
				t.Fatal("no end")
			}
		}
	}
	waiting, err := fill(0, false)
	wantRefusal(t, "a waiting sender past the site's", err, "too many shares waiting for a receiver (at most 120")
	if len(waiting) != siteHeld*lim.held() {
		t.Fatalf("%d senders wait, want %d", len(waiting), siteHeld*lim.held())
	}
	if _, err := r.Open(KindShare, site(2, 0, 1), 0); err != nil {
		t.Fatalf("another site: %v", err)
	}
	for i, o := range waiting {
		if _, _, err := r.ClaimChannel(o.Channel, At{}, ip(i)); err != nil {
			t.Fatal(err)
		}
	}
	more, err := fill(100, true)
	wantRefusal(t, "a share past the site's", err, "too many shares open at once (at most 200")
	if n := len(waiting) + len(more); n != lim.Sessions/2 {
		t.Fatalf("%d of %d sessions are one site's, want half", n, lim.Sessions)
	}
	r.mu.Lock()
	for _, b := range r.bySID {
		r.free(b, "test", ErrExpired)
	}
	left := len(r.heldBy)
	r.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d sources still counted with no share live", left)
	}
}

// A site's limits are never under a network's, on the smallest relay too.
func TestSiteLimitsNotUnderASource(t *testing.T) {
	t.Parallel()
	for sessions := range 500 {
		l := DefaultLimits
		l.Sessions = sessions
		if l.siteHeld() < l.held() || l.siteOpened() < l.opened() {
			t.Fatalf("%d sessions: a site %d and %d, a source %d and %d", sessions, l.siteHeld(), l.siteOpened(), l.held(), l.opened())
		}
	}
}
