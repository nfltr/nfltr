// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

// spy is an issuer seen from a relay: renewals answered renewErr when set,
// onSpend run after an ok spend, each renewal and end reported.
type spy struct {
	pluspass.Spender
	renewErr error
	onSpend  func()
	renews   chan error
	ends     chan bool
}

func newSpy(is pluspass.Spender) *spy {
	return &spy{Spender: is, renews: make(chan error, 16), ends: make(chan bool, 16)}
}

func (s *spy) Spend(ctx context.Context, tok []byte, share [16]byte, relay [32]byte) (uint64, int64, error) {
	g, may, err := s.Spender.Spend(ctx, tok, share, relay)
	if err == nil && s.onSpend != nil {
		s.onSpend()
	}
	return g, may, err
}

func (s *spy) Renew(ctx context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, peer [32]byte, carry int64) error {
	err := s.renewErr
	if err == nil {
		err = s.Spender.Renew(ctx, tok, share, relay, gen, peer, carry)
	}
	s.renews <- err
	return err
}

func (s *spy) End(ctx context.Context, tok []byte, share [16]byte, relay [32]byte, gen uint64, carried int64, finished bool) error {
	err := s.Spender.End(ctx, tok, share, relay, gen, carried, finished)
	s.ends <- finished
	return err
}

func recv[T any](t *testing.T, c chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-afterIn(10 * time.Second):
		t.Fatalf("no %s", what)
	}
	panic("unreachable")
}

// leased opens a share with a pass at a relay spending at s.
func leased(t *testing.T, clk *clock, renewErr error) (*Rendezvous, *spy, *box, func() *Rendezvous, []byte) {
	t.Helper()
	_, k, toks, is := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 1)
	s := newSpy(is)
	s.renewErr = renewErr
	r := NewRendezvous(DefaultLimits, clk.now)
	r.Passes = relayVerifier(t, clk, s, k.Key)
	o, err := r.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{})
	if err != nil {
		t.Fatal(err)
	}
	b := r.bySID[o.SID]
	r.mu.Lock()
	b.att[0] = 1 // the sender's stream attached: not abandoned
	r.mu.Unlock()
	other := func() *Rendezvous {
		o := NewRendezvous(DefaultLimits, clk.now)
		o.Passes = relayVerifier(t, clk, is, k.Key)
		return o
	}
	return r, s, b, other, toks[0]
}

// leaseFrom waits until b's lease runs RelayLease from sent: the renewal
// the issuer answered is applied (renew), or the share ended.
func leaseFrom(t *testing.T, r *Rendezvous, b *box, sent time.Time) {
	t.Helper()
	for end := stalltest.NewDeadline(10 * time.Second); !end.Passed(); sleepIn(time.Millisecond) {
		r.mu.Lock()
		ok := b.freed || !b.lease.Before(sent.Add(pluspass.RelayLease))
		r.mu.Unlock()
		if ok {
			return
		}
	}
	t.Fatal("the renewal was not applied")
}

func freed(r *Rendezvous, b *box) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return b.freed, b.err
}

// TestPassLeaseRenewsAndReleases (spec/PlusPass.tla Renew, EndShare,
// ServeEnd): the relay renews its lease every RenewEvery and carries the
// share past its first RelayLease; another relay is ErrHeld meanwhile;
// the share ending unserved releases it, and the other relay takes it over.
func TestPassLeaseRenewsAndReleases(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r, s, b, other, tok := leased(t, clk, nil)
		r2 := other()
		if _, err := r2.OpenPass(KindShare, ipA, 0, tok, sh1, At{}); !errors.Is(err, ErrHeld) {
			t.Fatalf("another relay under the lease: %v, want ErrHeld", err)
		}
		for range 4 { // 80 s: past the first RelayLease
			clk.add(pluspass.RenewEvery + time.Second)
			r.Sweep()
			if err := recv(t, s.renews, "renewal"); err != nil {
				t.Fatal(err)
			}
			leaseFrom(t, r, b, clk.now()) // the spy answers before the relay applies it
		}
		r.Sweep()
		if f, err := freed(r, b); f {
			t.Fatalf("a renewed share ended: %v", err)
		}
		r.mu.Lock()
		r.free(b, "closed", nil)
		r.mu.Unlock()
		if served := recv(t, s.ends, "end"); served {
			t.Fatal("an unclaimed share's end said served")
		}
		if _, err := r2.OpenPass(KindShare, ipA, 0, tok, sh1, At{}); err != nil {
			t.Fatalf("a takeover after the release: %v", err)
		}
	})
}

// TestPassLeaseLapses (spec/PlusPass.tla Lapse, mutant keep-serving): a
// relay whose renewals go unanswered stops carrying the share once its
// lease lapses, before the issuer's lease ends.
func TestPassLeaseLapses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r, s, b, _, _ := leased(t, clk, pluspass.ErrIssuerDown)
		for range 2 {
			clk.add(pluspass.RenewEvery + time.Second)
			r.Sweep()
			recv(t, s.renews, "renewal")
			sleepIn(2 * time.Second) // renew waits a second after an unanswered one
		}
		if f, _ := freed(r, b); f {
			t.Fatal("the share ended before its lease lapsed")
		}
		clk.add(pluspass.RelayLease - 2*(pluspass.RenewEvery+time.Second) + time.Second)
		r.Sweep()
		if f, err := freed(r, b); !f || !errors.Is(err, errLeaseLost) {
			t.Fatalf("a lapsed lease: freed %v, %v; want ended with errLeaseLost", f, err)
		}
	})
}

// TestPassLeaseOutage: an issuer away for 30 s, from just before a renewal,
// ends no share: the relay asks again RenewRetry after no answer, not at
// its next RenewEvery.
func TestPassLeaseOutage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r, s, b, _, _ := leased(t, clk, pluspass.ErrIssuerDown)
		clk.add(pluspass.RenewEvery + time.Second)
		for gone := time.Duration(0); gone < 30*time.Second; gone += pluspass.RenewRetry + time.Second {
			r.Sweep()
			recv(t, s.renews, "renewal")
			sleepIn(2 * time.Second) // renew waits a second after an unanswered one
			clk.add(pluspass.RenewRetry + time.Second)
		}
		s.renewErr = nil // back
		r.Sweep()
		if err := recv(t, s.renews, "renewal"); err != nil {
			t.Fatal(err)
		}
		leaseFrom(t, r, b, clk.now())
		clk.add(pluspass.RenewEvery - time.Second)
		r.Sweep()
		if f, err := freed(r, b); f {
			t.Fatalf("a 30 s outage ended the share: %v", err)
		}
	})
}

// TestPassLeaseRefusedEnds (spec/PlusPass.tla Renew refused): a renewal
// the issuer refuses ends the share at once.
func TestPassLeaseRefusedEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r, s, b, _, _ := leased(t, clk, pluspass.ErrLost)
		clk.add(pluspass.RenewEvery + time.Second)
		r.Sweep()
		recv(t, s.renews, "renewal")
		deadline := time.Now().Add(10 * time.Second)
		for {
			if f, err := freed(r, b); f {
				if !errors.Is(err, errLeaseLost) {
					t.Fatalf("ended with %v, want errLeaseLost", err)
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("a refused renewal left the share carried")
			}
			sleepIn(time.Millisecond)
		}
	})
}

// TestPassReleasedWhenOpenFailsAfterOk (spec/PlusPass.tla ServeEnd
// "released"): an open refused after the issuer's ok (the relay busy
// since) releases the share unserved: the next relay takes it over.
func TestPassReleasedWhenOpenFailsAfterOk(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		lim := DefaultLimits
		lim.Sessions = 1
		_, k, toks, is := passRelay(t, lim, clk, 10*MaxFrame, 1)
		s := newSpy(is)
		r := NewRendezvous(lim, clk.now)
		r.Passes = relayVerifier(t, clk, s, k.Key)
		s.onSpend = func() {
			if _, err := r.Open(KindShare, ipB, 0); err != nil {
				t.Error(err)
			}
		}
		if _, err := r.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{}); !errors.Is(err, ErrBusy) {
			t.Fatalf("an open busy after the ok: %v, want ErrBusy", err)
		}
		if served := recv(t, s.ends, "release"); served {
			t.Fatal("a release said served")
		}
		r2 := NewRendezvous(DefaultLimits, clk.now)
		r2.Passes = relayVerifier(t, clk, is, k.Key)
		if _, err := r2.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{}); err != nil {
			t.Fatalf("the next relay after the release: %v", err)
		}
	})
}
