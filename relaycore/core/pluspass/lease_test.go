// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func at(is *Issuer, d time.Duration) { is.Now = func() time.Time { return t0.Add(d) } }

func oneSpentPass(t *testing.T, path string) (*Issuer, []byte) {
	t.Helper()
	is := spender(t, path)
	toks, err := passes(t, is, "plus_monthly", "tok-plus", 1)
	if err != nil || len(toks) != 1 {
		t.Fatalf("issue: %d passes, %v", len(toks), err)
	}
	if g, _, err := is.Spend(ctx, toks[0], sh1, relayA); err != nil || g != 1 {
		t.Fatalf("the first spend: tenure %d, %v", g, err)
	}
	return is, toks[0]
}

// TestHolderLease (spec/PlusPass.tla OneChainPerSpend, Serve, Renew,
// mutants accept-other, takeover-adds): while relay A's lease is live its
// share is ok again for A (a new tenure, until it named a peer) and for the
// peer A named, ErrHeld for any other relay; once the lease expires another relay takes it over and replaces
// the chain: A and its peer are refused from then on.
func TestHolderLease(t *testing.T) {
	is, tok := oneSpentPass(t, "")
	if g, _, err := is.Spend(ctx, tok, sh1, relayA); err != nil || g != 2 {
		t.Fatalf("the holder's retry: %d %v", g, err)
	}
	if _, _, err := is.Spend(ctx, tok, sh1, relayB); !errors.Is(err, ErrHeld) {
		t.Fatalf("another relay under the holder's lease: %v, want ErrHeld", err)
	}
	if err := is.Renew(ctx, tok, sh1, relayB, 2, [32]byte{}, 0); !errors.Is(err, ErrLost) {
		t.Fatalf("a renewal by a relay not of the chain: %v, want ErrLost", err)
	}
	at(is, IssuerLease-time.Second)
	if err := is.Renew(ctx, tok, sh1, relayA, 2, sha256.Sum256(relayB[:]), 0); err != nil {
		t.Fatalf("the holder's renewal naming B: %v", err)
	}
	if g, _, err := is.Spend(ctx, tok, sh1, relayB); err != nil || g != 2 {
		t.Fatalf("the named peer: %d %v", g, err)
	}
	if err := is.Renew(ctx, tok, sh1, relayB, 2, sha256.Sum256(relayC[:]), 0); err != nil {
		t.Fatalf("the peer's renewal: %v", err)
	}
	if _, _, err := is.Spend(ctx, tok, sh1, relayC); !errors.Is(err, ErrHeld) {
		t.Fatalf("a relay the peer named (only the holder names): %v, want ErrHeld", err)
	}
	at(is, 2*IssuerLease) // the renewal at IssuerLease-1s ran out
	if g, _, err := is.Spend(ctx, tok, sh1, relayC); err != nil || g != 3 {
		t.Fatalf("a takeover after the lease expired: tenure %d, %v", g, err)
	}
	for _, r := range [][32]byte{relayA, relayB} {
		if _, _, err := is.Spend(ctx, tok, sh1, r); !errors.Is(err, ErrHeld) {
			t.Fatalf("the old chain after a takeover: %v, want ErrHeld (replaced, not joined)", err)
		}
		if err := is.Renew(ctx, tok, sh1, r, 2, [32]byte{}, 0); !errors.Is(err, ErrLost) {
			t.Fatalf("the old chain's renewal: %v, want ErrLost", err)
		}
	}
}

// TestReleaseAndEnd (spec/PlusPass.tla ServeEnd, mutant
// release-after-served): the holder's unserved end releases the share
// (another relay takes it over at once); a served end spends the pass for
// good, also past every lease; an end of an older tenure changes nothing.
func TestReleaseAndEnd(t *testing.T) {
	is, tok := oneSpentPass(t, "")
	if err := is.End(ctx, tok, sh1, relayB, 1, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := is.Spend(ctx, tok, sh1, relayB); !errors.Is(err, ErrHeld) {
		t.Fatalf("a release by a relay not of the chain was taken: %v", err)
	}
	if err := is.End(ctx, tok, sh1, relayA, 1, 0, false); err != nil {
		t.Fatal(err)
	}
	if g, _, err := is.Spend(ctx, tok, sh1, relayB); err != nil || g != 2 {
		t.Fatalf("a takeover of a released share: %d %v", g, err)
	}
	if err := is.End(ctx, tok, sh1, relayA, 1, 0, false); err != nil { // stale: tenure 1
		t.Fatal(err)
	}
	if g, _, err := is.Spend(ctx, tok, sh1, relayB); err != nil || g != 3 {
		t.Fatalf("an older tenure's end changed the record: %d %v", g, err)
	}
	if err := is.End(ctx, tok, sh1, relayB, 3, 0, true); err != nil {
		t.Fatal(err)
	}
	at(is, 3*IssuerLease)
	for _, r := range [][32]byte{relayA, relayB, relayC} {
		if _, _, err := is.Spend(ctx, tok, sh1, r); !errors.Is(err, ErrSpent) {
			t.Fatalf("a share served and ended reopened: %v, want ErrSpent", err)
		}
	}
	if err := is.End(ctx, tok, sh1, relayB, 3, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := is.Spend(ctx, tok, sh1, relayC); !errors.Is(err, ErrSpent) {
		t.Fatalf("a release after the served end reopened the share: %v", err)
	}
}

// TestLeaseAfterRestart (spec/PlusPass.tla Crash): the records and their
// chains come back from the file; a held record's lease restarts in full.
func TestLeaseAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spent")
	is, tok := oneSpentPass(t, path)
	if err := is.Renew(ctx, tok, sh1, relayA, 1, sha256.Sum256(relayB[:]), 0); err != nil {
		t.Fatal(err)
	}
	again := spender(t, path)
	at(again, IssuerLease/2)
	if _, _, err := again.Spend(ctx, tok, sh1, relayC); !errors.Is(err, ErrHeld) {
		t.Fatalf("after a restart: %v, want ErrHeld", err)
	}
	if g, _, err := again.Spend(ctx, tok, sh1, relayB); err != nil || g != 1 {
		t.Fatalf("the named peer after a restart: %d %v", g, err)
	}
	at(again, IssuerLease/2+IssuerLease)
	if g, _, err := again.Spend(ctx, tok, sh1, relayC); err != nil || g != 2 {
		t.Fatalf("a takeover a lease after the restart: %d %v", g, err)
	}
}

// TestLeaseNumbers: the relay's lease plus the clock skew allowed is
// within the issuer's, and a relay renews at least twice in its lease.
func TestLeaseNumbers(t *testing.T) {
	if RelayLease+Skew >= IssuerLease || 2*RenewEvery+SpendTimeout > RelayLease {
		t.Fatalf("RelayLease %v + Skew %v must be under IssuerLease %v; RenewEvery %v twice, plus SpendTimeout %v, within RelayLease", RelayLease, Skew, IssuerLease, RenewEvery, SpendTimeout)
	}
}

// TestLeaseOverHTTP: renew and end over POST spend, ErrHeld and ErrLost by
// their codes.
func TestLeaseOverHTTP(t *testing.T) {
	is, tok := oneSpentPass(t, "")
	srv := httptest.NewServer(http.HandlerFunc(is.ServeSpend))
	defer srv.Close()
	c := IssuerClient{URL: srv.URL}
	if _, _, err := c.Spend(ctx, tok, sh1, relayB); !errors.Is(err, ErrHeld) {
		t.Fatalf("held: %v", err)
	}
	if err := c.Renew(ctx, tok, sh1, relayB, 1, [32]byte{}, 0); !errors.Is(err, ErrLost) {
		t.Fatalf("lost: %v", err)
	}
	if err := c.Renew(ctx, tok, sh1, relayA, 1, sha256.Sum256(relayB[:]), 0); err != nil {
		t.Fatal(err)
	}
	if g, _, err := c.Spend(ctx, tok, sh1, relayB); err != nil || g != 1 {
		t.Fatalf("the peer: %d %v", g, err)
	}
	if err := c.End(ctx, tok, sh1, relayA, 1, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Spend(ctx, tok, sh1, relayA); !errors.Is(err, ErrSpent) {
		t.Fatalf("after the served end: %v", err)
	}
}

// TestStaleTenureEndChangesNothing (spec/PlusPass.tla ServeEnd's tenure):
// the holder's end of its older tenure, arriving after it took the share
// over again, leaves the new tenure held.
func TestStaleTenureEndChangesNothing(t *testing.T) {
	is, tok := oneSpentPass(t, "")
	if err := is.End(ctx, tok, sh1, relayA, 1, 0, false); err != nil {
		t.Fatal(err)
	}
	if g, _, err := is.Spend(ctx, tok, sh1, relayA); err != nil || g != 2 {
		t.Fatalf("a takeover by the same relay: %d %v", g, err)
	}
	if err := is.End(ctx, tok, sh1, relayA, 1, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := is.Spend(ctx, tok, sh1, relayB); !errors.Is(err, ErrHeld) {
		t.Fatalf("an end of tenure 1 released tenure 2: %v", err)
	}
}

// TestRestartAtEveryStep (spec/PlusPass.tla Crash, NoDoubleSpend,
// OneChainPerSpend; mutants lose-on-restart, end-not-durable,
// peer-not-durable): the issuer restarted from its file after each
// step of a pass's record (spent, its peer named, released, taken over,
// ended) refuses the pass for another share at every relay, and answers
// its own share as before the restart: the chain ok (its lease restarted
// in full; a holder with no peer in a new tenure, one with a peer ErrHeld),
// any other relay ErrHeld; released, the next relay takes it
// over; ended, ErrSpent for every relay. Until its spent set is loaded it
// spends nothing (fail closed).
func TestRestartAtEveryStep(t *testing.T) {
	sha := func(r [32]byte) [32]byte { return sha256.Sum256(r[:]) }
	for _, step := range []struct {
		name  string
		do    func(*Issuer, []byte) error
		gen   uint64     // the record's tenure after the step
		chain [][32]byte // the relays its retry is ok for; none: no chain
		ended bool
	}{
		{"spent", func(*Issuer, []byte) error { return nil }, 1, [][32]byte{relayA}, false},
		{"peer named", func(is *Issuer, tok []byte) error { return is.Renew(ctx, tok, sh1, relayA, 1, sha(relayB), 0) }, 1, [][32]byte{relayA, relayB}, false},
		{"released", func(is *Issuer, tok []byte) error { return is.End(ctx, tok, sh1, relayA, 1, 0, false) }, 1, nil, false},
		{"taken over", func(is *Issuer, tok []byte) error {
			if err := is.End(ctx, tok, sh1, relayA, 1, 0, false); err != nil {
				return err
			}
			_, _, err := is.Spend(ctx, tok, sh1, relayB)
			return err
		}, 2, [][32]byte{relayB}, false},
		{"ended", func(is *Issuer, tok []byte) error { return is.End(ctx, tok, sh1, relayA, 1, 0, true) }, 1, nil, true},
	} {
		t.Run(step.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "spent")
			is, tok := oneSpentPass(t, path)
			if err := step.do(is, tok); err != nil {
				t.Fatal(err)
			}
			loading := issuer(t, nil) // restarted, its spent set not loaded yet
			if _, _, err := loading.Spend(ctx, tok, sh2, relayC); err == nil || errors.Is(err, ErrSpent) {
				t.Fatalf("an issuer still loading its spent set: %v, want a refusal that keeps the pass", err)
			}
			again := spender(t, path)
			for _, r := range [][32]byte{relayA, relayB, relayC} {
				if _, _, err := again.Spend(ctx, tok, sh2, r); !errors.Is(err, ErrSpent) {
					t.Fatalf("another share after the restart: %v, want ErrSpent", err)
				}
			}
			switch {
			case step.ended:
				for _, r := range [][32]byte{relayA, relayB, relayC} {
					if _, _, err := again.Spend(ctx, tok, sh1, r); !errors.Is(err, ErrSpent) {
						t.Fatalf("a share served and ended, after the restart: %v, want ErrSpent", err)
					}
				}
			case step.chain == nil: // released: the next relay takes it over
				if g, _, err := again.Spend(ctx, tok, sh1, relayC); err != nil || g != step.gen+1 {
					t.Fatalf("a released share's takeover after the restart: tenure %d, %v", g, err)
				}
			default:
				if len(step.chain) == 2 { // the holder named its peer
					if _, _, err := again.Spend(ctx, tok, sh1, step.chain[0]); !errors.Is(err, ErrHeld) {
						t.Fatalf("the holder's retry while its peer may carry: %v, want ErrHeld", err)
					}
					if g, _, err := again.Spend(ctx, tok, sh1, step.chain[1]); err != nil || g != step.gen {
						t.Fatalf("the peer's retry after the restart: tenure %d, %v (want %d)", g, err, step.gen)
					}
				} else if g, _, err := again.Spend(ctx, tok, sh1, step.chain[0]); err != nil || g != step.gen+1 {
					t.Fatalf("the holder's retry after the restart: tenure %d, %v (want %d)", g, err, step.gen+1)
				}
				if _, _, err := again.Spend(ctx, tok, sh1, relayC); !errors.Is(err, ErrHeld) {
					t.Fatalf("another relay after the restart: %v, want ErrHeld (the lease restarted)", err)
				}
			}
		})
	}
}
