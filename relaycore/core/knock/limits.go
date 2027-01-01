// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package knock

import (
	"net/netip"

	"github.com/nfltr/nfltr/relaycore/platform/connlimit"
	"golang.org/x/time/rate"
)

// What the requests with no account hold or cost, beside Settings. Each is
// refused at ServeHTTP before the store waits or checks a proof.
const (
	// contactWaits is how many waits one contact holds at once: a receiver
	// has one, and one it lost without the relay seeing the connection end
	// lasts Hold at most, so it meets this only after eight cuts in 50 s.
	contactWaits = 8
	// sourceWaits is how many waits one source holds at once. Its knocks
	// (SourceBurst, then SourceRate a second, each request TTL long) give
	// it at most 210 live requests, so with a wait on each the knocks'
	// limit refuses first (TestWaitsOfEveryRequestASourceCanMake).
	sourceWaits = 256
	// relayWaits is how many waits the relay holds, every source together.
	relayWaits = 10_000
	// proofRate and proofBurst are one source's pending, answer and revoke
	// requests, each a signature check. A sender asks for its share's
	// pending requests every 2 s, so PerSource shares ask 16 times a
	// second; an answer past the burst goes out at the next asking
	// (TestSendersOfOneSourceAskOn).
	proofRate  = 20
	proofBurst = 128
)

// budget is one source's token buckets.
type budget struct {
	parks  *rate.Limiter // parks and knocks (Settings.SourceRate)
	proofs *rate.Limiter // pending, answer, revoke
}

// budget is src's, made on its first request. st.mu held.
func (st *Store) budget(src netip.Addr) *budget {
	b, ok := st.srcs.Get(src)
	if !ok {
		b = &budget{parks: rate.NewLimiter(rate.Limit(st.s.SourceRate), st.s.SourceBurst), proofs: rate.NewLimiter(proofRate, proofBurst)}
		st.srcs.Add(src, b)
	}
	return b
}

// allowProof takes one of src's proof checks (ErrSlow when none is left).
func (st *Store) allowProof(src netip.Addr) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.budget(connlimit.SourceKey(src)).proofs.AllowN(st.now(), 1) {
		return ErrSlow
	}
	return nil
}

// holdWait counts one wait on contact c's request at rid to the request,
// to src and to the relay until release, or refuses it over any of them.
// A request that is gone holds nothing (ErrGone, as Wait).
func (st *Store) holdWait(src netip.Addr, rid RID, c Contact) (release func(), err error) {
	src = connlimit.SourceKey(src)
	st.mu.Lock()
	defer st.mu.Unlock()
	var r *request
	if sh := st.live(rid, st.now()); sh != nil {
		r = sh.reqs[c]
	}
	switch {
	case r == nil:
		return nil, ErrGone
	case r.waits >= contactWaits || st.waits[src] >= sourceWaits:
		return nil, ErrSlow
	case st.held >= relayWaits:
		return nil, ErrFull
	}
	r.waits++
	st.waits[src]++
	st.held++
	return func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		r.waits--
		st.held--
		if st.waits[src]--; st.waits[src] <= 0 {
			delete(st.waits, src)
		}
	}, nil
}
