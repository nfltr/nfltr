// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

// lostAnswer is an issuer whose answers do not reach the relay (down, or
// the answer lost: spec/PlusPass.tla Timeout); serve: the spend still
// reached the issuer.
type lostAnswer struct {
	is    pluspass.Spender
	serve bool
}

func (l lostAnswer) Spend(ctx context.Context, tok []byte, share [16]byte, relay [32]byte) (uint64, int64, error) {
	if l.serve {
		_, _, _ = l.is.Spend(ctx, tok, share, relay)
	}
	return 0, 0, pluspass.ErrIssuerDown
}

func (l lostAnswer) Renew(context.Context, []byte, [16]byte, [32]byte, uint64, [32]byte, int64) error {
	return pluspass.ErrIssuerDown
}

func (l lostAnswer) End(context.Context, []byte, [16]byte, [32]byte, uint64, int64, bool) error {
	return pluspass.ErrIssuerDown
}

// TestPassSpendsOnceAcrossRelays (spec/PlusPass.tla NoDoubleSpend): any
// listed relay takes a pass and the issuer holds the one spent set. One
// pass presented at once for 8 shares at each of two relays opens one
// share; the 15 others are refused as used; the issuer restarted from its
// file still refuses it for another share, opens its own share again at
// its holder and holds it from the other relay (OneChainPerSpend).
func TestPassSpendsOnceAcrossRelays(t *testing.T) {
	t.Parallel()
	// The wall clock: UseSpent drops expired keys' records by it.
	clk := &clock{t: time.Now()}
	_, k, toks, is := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 1)
	path := filepath.Join(t.TempDir(), "spent")
	sp, err := pluspass.OpenSpent(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := is.UseSpent(sp); err != nil {
		t.Fatal(err)
	}
	r1, r2 := NewRendezvous(DefaultLimits, clk.now), NewRendezvous(DefaultLimits, clk.now)
	r1.Passes, r2.Passes = relayVerifier(t, clk, is, k.Key), relayVerifier(t, clk, is, k.Key)
	var wg sync.WaitGroup
	var opened, used atomic.Int32
	var first atomic.Value
	for i := range 8 {
		for j, r := range []*Rendezvous{r1, r2} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				share := [16]byte{0xff, byte(i), byte(j)} // never sh1, sh2 or sh3
				_, err := r.OpenPass(KindShare, ipA, 0, toks[0], share, At{})
				switch {
				case err == nil:
					opened.Add(1)
					first.Store(share)
				case errors.Is(err, pluspass.ErrSpent):
					used.Add(1)
				default:
					t.Errorf("an open with the pass: %v", err)
				}
			}()
		}
	}
	wg.Wait()
	if opened.Load() != 1 || used.Load() != 15 {
		t.Fatalf("16 shares with one pass at two relays: %d opened, %d refused as used; want 1, 15", opened.Load(), used.Load())
	}
	sp, err = pluspass.OpenSpent(path) // the issuer restarts from its file
	if err != nil {
		t.Fatal(err)
	}
	if err := is.UseSpent(sp); err != nil {
		t.Fatal(err)
	}
	if _, err := r1.OpenPass(KindShare, ipA, 0, toks[0], sh3, At{}); !errors.Is(err, ErrPass) || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("another share after the issuer's restart: %v, want ErrPass saying already used", err)
	}
	sh := first.Load().([16]byte)
	rs := []*Rendezvous{r1, r2} // share[2]: the relay it opened at, its holder
	if _, err := rs[sh[2]].OpenPass(KindShare, ipA, 0, toks[0], sh, At{}); err != nil {
		t.Fatalf("the share's own retry at its relay after the issuer's restart: %v", err)
	}
	if _, err := rs[1-sh[2]].OpenPass(KindShare, ipA, 0, toks[0], sh, At{}); !errors.Is(err, ErrHeld) {
		t.Fatalf("the share at the other relay after the issuer's restart: %v, want ErrHeld (the holder's lease restarted)", err)
	}
}

// TestPassIssuerDown (spec/PlusPass.tla Timeout, RetryKeepsPass): an
// issuer that does not answer refuses the open, fail closed, with
// ErrIssuerDown (notice 20, 503; not ErrPass: the client keeps the pass),
// nothing opened; when its spend had reached the issuer (the answer lost,
// or the relay vanished), the share's retry at the next relay is ErrHeld
// (notice 20 with its text, the pass kept) until that relay's lease runs
// out, then opens with the same pass, which no other share takes.
func TestPassIssuerDown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		_, k, toks, is := passRelay(t, DefaultLimits, clk, 50_000_000_000, 2) // a lost answer leaves its booking counted
		for _, served := range []bool{false, true} {
			down := NewRendezvous(DefaultLimits, clk.now)
			down.Passes = relayVerifier(t, clk, lostAnswer{is, served}, k.Key)
			_, err := down.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{})
			if !errors.Is(err, ErrIssuerDown) || errors.Is(err, ErrPass) || len(down.bySID) != 0 || !strings.Contains(err.Error(), "the pass was kept") {
				t.Fatalf("the issuer did not answer (served %v): %v (%d sessions), want ErrIssuerDown naming the next step and nothing opened", served, err, len(down.bySID))
			}
			if _, err := down.Open(KindShare, ipA, MaxFrame); err != nil {
				t.Fatalf("a free share while the issuer is down: %v, want it open", err)
			}
			if n, _ := noticeOf(err); n != NoticeIssuerDown || NoticeIssuerDown != 20 || !errors.Is(errOf(NoticeIssuerDown, ""), ErrIssuerDown) || HTTPStatus(err) != http.StatusServiceUnavailable {
				t.Fatalf("ErrIssuerDown's notice: %d (want 20 both ways, 503)", n)
			}
		}
		next := NewRendezvous(DefaultLimits, clk.now)
		next.Passes = relayVerifier(t, clk, is, k.Key)
		_, err := next.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{})
		if !errors.Is(err, ErrHeld) || errors.Is(err, ErrPass) || !strings.Contains(err.Error(), "the pass was kept") {
			t.Fatalf("the share's retry at the next relay under the lost relay's lease: %v, want ErrHeld", err)
		}
		if n, text := noticeOf(err); n != NoticeIssuerDown || !errors.Is(errOf(n, text), ErrHeld) || HTTPStatus(err) != http.StatusServiceUnavailable {
			t.Fatalf("ErrHeld's notice: %d %q (want 20 with its text, 503)", n, text)
		}
		clk.add(pluspass.IssuerLease + time.Second) // the lost relay's lease ran out
		if _, err := next.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{}); err != nil {
			t.Fatalf("the share's retry at the next relay: %v", err)
		}
		if _, err := next.OpenPass(KindShare, ipA, 0, toks[0], sh2, At{}); !errors.Is(err, ErrPass) {
			t.Fatalf("another share with the pass: %v, want ErrPass", err)
		}
		rv, c := memRelayAt(t, DefaultLimits, clk.now)
		rv.Passes = relayVerifier(t, clk, lostAnswer{is, false}, k.Key)
		if _, err := c.OpenPass(context.Background(), KindShare, 0, toks[1], sh3); !errors.Is(err, ErrIssuerDown) || errors.Is(err, ErrPass) {
			t.Fatalf("over HTTP: %v, want ErrIssuerDown", err)
		}
	})
}

// TestFreeDayBudgetIsPerRelay (finding F2): the free day budget is each
// relay's own count in memory: a source that spent it at r1 gets it again
// at r2. The relays share nothing (the relay keeps no user data and there
// is no mesh); the free tier's "10 GB a day" is a day per relay, per
// source address.
func TestFreeDayBudgetIsPerRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		lim := Limits{Cap: 4 * MaxFrame, DayBytes: 4 * MaxFrame, PerHour: 30, Channels: 9, Sources: 9, Sessions: 99, Queued: 1 << 20}
		r1, r2 := NewRendezvous(lim, clk.now), NewRendezvous(lim, clk.now)
		if err := send0(t, r1, 3); err != nil {
			t.Fatalf("most of the day's budget at r1: %v", err)
		}
		_, err := r1.Open(KindShare, ipA, 2*MaxFrame)
		wantRefusal(t, "past the day at r1", err, "a day for shares without an account")
		if err := send0(t, r2, 3); err != nil {
			t.Fatalf("the same source's day at r2: %v", err)
		}
	})
}
