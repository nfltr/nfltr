// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"net/netip"
	"slices"
	"time"
)

// punchAttempts is the most attempts one round makes toward a pair: a
// retry, with its own exchange and round trip, only after no candidate
// answered (relay spec/PunchRound.tla RetryBound, RetryOnlyNoAnswer).
const punchAttempts = 3

// punchAttempt is one attempt's account, for tests (DirectClient.attempted).
type punchAttempt struct {
	n         int           // 1..punchAttempts
	rtt, wait time.Duration // the exchange's round trip, the wait after the sync
	sinceSync time.Duration // the sync to the dial
	reason    string        // "" won, else why not
}

// punchRound punches p up to punchAttempts times; p.mu held. It returns
// the last attempt's reason ("" when one won) and how many it made. The
// session runs relayed meanwhile (the round never holds it: NeverHeld),
// and a session that ended starts no further attempt (its loop reports
// nothing for it: TestDirectPunchRoundStopsWhenTheSessionEnds).
func (s *DirectSession) punchRound(p *directPair) (reason string, n int) {
	s.d.cfg.paths.startRound()
	tr := traceRound()
	defer tr.end()
	tr.up()
	for n = 1; ; n++ {
		reason = s.punch(p, n, tr)
		if reason == "" {
			s.d.count("ok")
		} else {
			s.d.count(reason)
		}
		if reason != ReasonNoAnswer || n == punchAttempts || s.ended() {
			return reason, n
		}
		if p.hopeless { // another attempt would be more of the same
			return reason, n
		}
	}
}

// hopeless keeps in p whether no punch passes between this end and the agent
// that offered theirs, its NAT's kind peerEDM (hopeless), and reports it;
// p.mu held.
func (s *DirectSession) hopeless(p *directPair, peerEDM *bool, theirs []netip.AddrPort) bool {
	ep := s.d.ep
	p.hopeless = hopeless(ep.edmOf(), peerEDM, ep.known(s.d.known.Load()), ep.knownItself(), theirs, p.own.all())
	return p.hopeless
}

// hopeless reports whether no punch passes between two ends as an attempt
// left them known, so that a second one after it is time lost (relay
// spec/PunchRound.tla GivesUpOnlyHopeless): both NATs give each destination
// a mapping of its own, so neither end's public address is one the other
// can reach, and no port guess finds a pair of those (sprayRole); IPv6 is
// not offered by both; the ends came from different public addresses; and
// neither knows a public IPv4 address of its own (an interface's, its
// gateway's mapping). An address of a network both are on (a VPN's) was
// tried by the attempt. Anything not known is hope.
func hopeless(edm, peerEDM *bool, mine, own, theirs, peerOwn []netip.AddrPort) bool {
	if edm == nil || peerEDM == nil || !*edm || !*peerEDM {
		return false
	}
	addrs := func(as []netip.AddrPort) (out []netip.Addr) {
		for _, a := range as {
			out = append(out, a.Addr().Unmap())
		}
		return out
	}
	m, t := addrs(mine), addrs(theirs)
	if offerOf(m).IPv6 && offerOf(t).IPv6 {
		return false
	}
	public4 := func(a netip.Addr) bool { return a.Is4() && isPublic(a) }
	if slices.ContainsFunc(addrs(own), public4) || slices.ContainsFunc(addrs(peerOwn), public4) {
		return false
	}
	_, apart := samePublic(m, t)
	return apart
}

// syncWait waits until half the exchange's round trip after the
// client's sync (synced) before it dials, so the agent's first probe
// (sent on reading the sync) has left its NAT when the first Initial
// reaches it (spec/PunchRound.tla InitialAfterProbe), or until ctx ends
// (the dial then fails at once: no answer). It returns that half. Early
// candidates went with the request, a round trip before the offer: no
// wait is left.
func syncWait(ctx context.Context, rtt time.Duration, synced time.Time) time.Duration {
	wait := rtt / 2
	select {
	case <-time.After(time.Until(synced.Add(wait))):
	case <-ctx.Done():
	}
	return wait
}

// ended reports whether the session is over: closed or reset here (a
// client's clean end closes Done only a detach bound after Close), or
// ended.
func (s *DirectSession) ended() bool {
	if s.nc.closed.Load() {
		return true
	}
	select {
	case <-s.c.Done():
		return true
	default:
		return false
	}
}
