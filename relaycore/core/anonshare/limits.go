// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"math"
	"net/netip"
	"time"
)

// What one source or one end may hold or send, beside Limits.
const (
	// sourceHeld is DefaultLimits.Held: the senders one source has waiting
	// for a receiver at once. Only senders count, and only until a receiver
	// claims: one address is often a whole network (a mobile carrier's NAT,
	// an office), and a cap that counted receivers let the senders waiting
	// there refuse every one of them (TestFullNetworkStillReceives).
	sourceHeld = 60
	// heldShareOf: a source's waiting senders are at most this part of the
	// relay's sessions, so a small relay (Limits.WithinBox) keeps room for
	// others; never under heldFloor.
	heldShareOf = 4
	heldFloor   = 2
	// openedShareOf: the live shares one source opened, waiting or received,
	// are at most this part of the relay's sessions, else two addresses that
	// receive their own shares fill it in hours
	// (TestHostileFourSourcesCannotHoldEverySession). It refuses a sender,
	// never a receiver.
	openedShareOf = 3
	// failedClaims is DefaultLimits.FailedClaims. A claim is at most one
	// guess at a code's three words, 2^33 of them (OneGuess), so an hour of
	// them wins 30/2^33 (1 in 286 million), a year under 1 in 32,000: the
	// words alone would bear far more. What sets it is the code a claim of a
	// live channel burns, right words or not: channels are easy to hit (up to
	// half of the pool is in use, pool), so one source burns at most 30
	// strangers' codes an hour, 15 expected if it does not know the channels.
	failedClaims = 30
	// An IPv6 site (siteKey: a /48) has 65,536 sources, so what they do
	// together is counted too, with room for a site of many people:
	// siteClaims sources' failed claims an hour (60 of the 999 channels'
	// codes expected burned, not all), and siteHeld sources' waiting senders
	// within 1/siteOpenedOf of the relay's sessions, which is also its live
	// shares opened. Opens an hour and bytes a day stay each source's.
	siteClaims   = 4
	siteHeld     = 2
	siteOpenedOf = 2
	// maxReport is a REPORT body's most bytes: its six words with room.
	maxReport = 96
	// maxReports is the most REPORTs one end sends: an app sends one a
	// share, and one sent again is dropped without ending the share.
	maxReports = 4
)

// sourceShares is what one source opened that is live: every share, and
// those of them no receiver claimed yet, and
// those a paused end keeps.
type sourceShares struct{ opened, waiting, parked int }

// held is the senders one source may have waiting at once: Held within the
// relay's sessions; no Held, no cap.
func (l Limits) held() int {
	if l.Held <= 0 {
		return math.MaxInt
	}
	return min(l.Held, max(l.Sessions/heldShareOf, heldFloor))
}

// opened is the live shares one source may have opened; no Held, no cap.
func (l Limits) opened() int {
	if l.Held <= 0 {
		return math.MaxInt
	}
	return max(l.Sessions/openedShareOf, heldFloor)
}

// siteOpened is the live shares one site may have opened.
func (l Limits) siteOpened() int {
	if l.Held <= 0 {
		return math.MaxInt
	}
	return max(l.Sessions/siteOpenedOf, l.opened())
}

// siteHeld is the senders one site may have waiting at once.
func (l Limits) siteHeld() int {
	if l.Held <= 0 {
		return math.MaxInt
	}
	return max(min(siteHeld*l.held(), l.siteOpened()), l.held())
}

// holds refuses one more share opened by ip's source over its caps. Opens
// alone ask it: a claim is bounded by the code it needs. r.mu held.
func (r *Rendezvous) holds(ip netip.Addr) error {
	h := r.heldBy[sourceKey(ip)]
	if n := r.lim.held(); h.waiting >= n {
		return r.lim.waitingErr(n)
	}
	if n := r.lim.opened(); h.opened >= n {
		return r.lim.openedErr(n)
	}
	if k, ok := siteKey(ip); ok {
		h := r.heldBy[k]
		if n := r.lim.siteHeld(); h.waiting >= n {
			return r.lim.waitingErr(n)
		}
		if n := r.lim.siteOpened(); h.opened >= n {
			return r.lim.openedErr(n)
		}
	}
	return nil
}

// count adds opened and waiting shares to k's. r.mu held.
func (r *Rendezvous) count(k netip.Prefix, opened, waiting int) {
	if !k.IsValid() {
		return
	}
	h := r.heldBy[k]
	h.opened += opened
	h.waiting += waiting
	if h.opened <= 0 {
		delete(r.heldBy, k)
		return
	}
	r.heldBy[k] = h
}

// hold counts b to its opener ip's source: waiting until a claim (received),
// opened until b is freed (unhold). r.mu held.
func (r *Rendezvous) hold(b *box, ip netip.Addr) {
	b.from, b.waits = sourceKey(ip), true
	b.site, _ = siteKey(ip)
	r.count(b.from, 1, 1)
	r.count(b.site, 1, 1)
}

// parks is the paused shares one source may have, as held's part of the
// relay: a paused share costs the relay what a waiting one does, for longer.
func (l Limits) parks() int { return l.held() }

// received ends b's wait for a receiver: its opener's source may have
// another sender waiting. r.mu held.
func (r *Rendezvous) received(b *box) {
	if !b.waits {
		return
	}
	b.waits = false
	r.count(b.from, 0, -1)
	r.count(b.site, 0, -1)
}

// unhold gives b back to its opener's source. r.mu held.
func (r *Rendezvous) unhold(b *box) {
	r.received(b)
	r.count(b.from, -1, 0)
	r.count(b.site, -1, 0)
}

// startClaim starts a claim of source s, or says how long to wait: a claim
// not settled counts as failed, so no number of claims at once passes the
// budget, nor its site's. r.mu held.
func (r *Rendezvous) startClaim(s *source, now time.Time) error {
	for _, b := range []*source{s, s.site} {
		if b != nil && b.failed != nil {
			if w := wait(b.failed, now, float64(b.claims+1)); w > 0 {
				return r.lim.claimErr(b.failed.Burst(), w)
			}
		}
	}
	s.claims++
	if s.site != nil {
		s.site.claims++
	}
	return nil
}

// settle ends a claim startClaim let start: one that failed is spent from
// s's budget and its site's, one that paired is free. A nil s is another relay's to
// charge. r.mu held.
func (s *source) settle(now time.Time, failed bool) {
	if s == nil {
		return
	}
	s.claims--
	if failed && s.failed != nil {
		s.failed.AllowN(now, 1)
	}
	s.site.settle(now, failed)
}

// claimEnds settles b's claim, once. r.mu held.
func (r *Rendezvous) claimEnds(b *box, failed bool) {
	b.claimer.settle(r.now(), failed)
	b.claimer = nil
}
