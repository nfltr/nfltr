// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"errors"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit/crashfs"
)

// TestFailedTriesKeepThePass (spec/PlusPass.tla FailureKeepsPass): a try
// that failed, whatever it carried, releases the share, and the next one,
// at any relay, takes the same pass; what it may carry is Bound less what
// they carried. A finish ends the pass, whatever is left.
func TestFailedTriesKeepThePass(t *testing.T) {
	t.Parallel()
	is, tok := oneSpentPass(t, "")
	pk, _ := keys(t)
	bound, gen := pk.Bound(), uint64(1)
	for i, r := range [][32]byte{relayA, relayB, relayC} {
		if err := is.Renew(ctx, tok, sh1, r, gen, [32]byte{}, 3*Reserve); err != nil {
			t.Fatal(err)
		}
		if err := is.End(ctx, tok, sh1, r, gen, 2*Reserve, false); err != nil {
			t.Fatal(err)
		}
		g, may, err := is.Spend(ctx, tok, sh1, [][32]byte{relayB, relayC, relayA}[i])
		if want := bound - int64(i+1)*2*Reserve; err != nil || may != want {
			t.Fatalf("try %d: may carry %d, %v; want %d", i+2, may, err, want)
		}
		gen = g
	}
	if err := is.End(ctx, tok, sh1, relayA, gen, Reserve, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := is.Spend(ctx, tok, sh1, relayB); !errors.Is(err, ErrSpent) {
		t.Fatalf("a finished transfer's pass: %v, want ErrSpent", err)
	}
}

// TestCarriedBound (spec/PlusPass.tla CarriedBound, NeverUnder): relays
// that book and carry, end, lose their end, die, or restart, with the
// issuer restarted from its file at any point, in 200 random orders: what
// they carried under one pass, whose holder never says that it finished, is
// never over Bound, and never over the issuer's count.
func TestCarriedBound(t *testing.T) {
	t.Parallel()
	pk, _ := keys(t)
	bound := pk.Bound()
	toks, err := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 1)
	if err != nil {
		t.Fatal(err)
	}
	tok, usedUp := toks[0], 0
	for seed := range uint64(200) {
		rng := rand.New(rand.NewPCG(seed, 1))
		disk, path := &crashfs.FS{}, filepath.Join("d", "spent")
		is := crashSpender(t, disk, path)
		now := time.Duration(0)
		var total int64
		type rel struct {
			id            [32]byte
			gen           uint64
			may, booked   int64
			carried       int64
			on            bool
			leaseTill     time.Duration
			restartedOnce byte
		}
		rs := []*rel{{id: relayA}, {id: relayB}}
		for range 150 {
			at(is, now)
			r := rs[rng.IntN(2)]
			if r.on && now >= r.leaseTill { // it stops by its own lease
				r.on = false
			}
			switch k := rng.IntN(12); {
			case !r.on && k < 6:
				g, may, err := is.Spend(ctx, tok, sh1, r.id)
				if errors.Is(err, ErrSpent) {
					usedUp++
				}
				if err == nil && rng.IntN(4) > 0 { // else the answer was lost
					r.gen, r.may, r.booked, r.carried, r.on, r.leaseTill = g, may, min(may, Reserve), 0, true, now+RelayLease
				}
			case r.on && k < 4: // book, then carry
				want := min(r.may, r.booked+int64(1+rng.IntN(8))*Reserve)
				if err := is.Renew(ctx, tok, sh1, r.id, r.gen, [32]byte{}, want); err != nil {
					r.on = false
				} else if rng.IntN(4) > 0 {
					r.booked, r.leaseTill = want, now+RelayLease
				}
			case r.on && k < 9:
				n := rng.Int64N(r.booked - r.carried + 1)
				r.carried += n
				total += n
			case r.on && k == 9: // the share fails, its end told or lost
				if r.on = false; rng.IntN(2) == 0 {
					_ = is.End(ctx, tok, sh1, r.id, r.gen, r.carried, false)
				}
			case k == 10: // the relay's process restarts: another id
				r.on = false
				r.restartedOnce++
				r.id[31] = r.restartedOnce
			case k == 11:
				disk.Crash()
				is = crashSpender(t, disk, path)
			}
			now += time.Duration(rng.IntN(40)) * time.Second
			if total > bound {
				t.Fatalf("seed %d: relays carried %d under one pass, over its %d", seed, total, bound)
			}
			for _, set := range is.spent.sets {
				for _, sp := range set {
					if total > sp.done+sp.booked {
						t.Fatalf("seed %d: carried %d, the issuer counts %d and %d", seed, total, sp.done, sp.booked)
					}
				}
			}
		}
	}
	if usedUp == 0 {
		t.Fatal("no order used the pass up: the bound was never met")
	}
}

// TestBookingPastTheBound: a relay cannot book more than is left, and a
// record from before the bytes were kept carried none.
func TestBookingPastTheBound(t *testing.T) {
	t.Parallel()
	is, tok := oneSpentPass(t, "")
	pk, _ := keys(t)
	if err := is.Renew(ctx, tok, sh1, relayA, 1, [32]byte{}, pk.Bound()+1); !errors.Is(err, ErrLost) {
		t.Fatalf("a booking past the bound: %v, want ErrLost", err)
	}
	if err := is.Renew(ctx, tok, sh1, relayA, 1, [32]byte{}, pk.Bound()); err != nil {
		t.Fatal(err)
	}
	at(is, IssuerLease+time.Second) // relay A died with it all booked
	if _, _, err := is.Spend(ctx, tok, sh1, relayB); !errors.Is(err, ErrSpent) {
		t.Fatalf("a pass whose relay died with all of it booked: %v, want ErrSpent", err)
	}
}

// TestTally: of the passes spent lately, those that reached their Bound with
// no finish are counted, after a restart too; one whose transfer still runs,
// or finished, or has some left, is not.
func TestTally(t *testing.T) {
	t.Parallel()
	disk, path := &crashfs.FS{}, filepath.Join("d", "spent")
	is := crashSpender(t, disk, path)
	pk, _ := keys(t)
	toks, err := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 5)
	if err != nil {
		t.Fatal(err)
	}
	bound := pk.Bound()
	want := func(when string, since time.Time, spent, atBound int) {
		t.Helper()
		if n, b := is.Tally(since); n != spent || b != atBound {
			t.Fatalf("%s: %d spent, %d at the bound; want %d, %d", when, n, b, spent, atBound)
		}
	}
	before := t0.Add(-time.Second)
	want("nothing spent", before, 0, 0)
	for i, c := range []struct {
		carry    int64
		end      bool
		finished bool
	}{{bound, true, false}, {bound, true, true}, {bound - 1, true, false}, {bound, false, false}, {bound, false, false}} {
		if _, _, err := is.Spend(ctx, toks[i], sh1, relayA); err != nil {
			t.Fatal(err)
		}
		if err := is.Renew(ctx, toks[i], sh1, relayA, 1, [32]byte{}, c.carry); err != nil {
			t.Fatal(err)
		}
		if c.end {
			if err := is.End(ctx, toks[i], sh1, relayA, 1, c.carry, c.finished); err != nil {
				t.Fatal(err)
			}
		}
	}
	want("two transfers still run", before, 5, 1)
	at(is, IssuerLease+time.Second)
	want("their relays died", before, 5, 3)
	want("spent before the days asked for", t0, 0, 0)
	disk.Crash()
	is = crashSpender(t, disk, path)
	want("the issuer restarted: a lease of its own", before, 5, 1)
	at(is, IssuerLease+time.Second)
	want("and that is over", before, 5, 3)
}
