// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/core/pluspass"
)

type passPlay struct{}

func (passPlay) Purchase(_ context.Context, product, token string) (pluspass.Purchase, error) {
	return pluspass.Purchase{ID: token, Product: product, Active: true, Ends: time.Now().Add(30 * 24 * time.Hour)}, nil
}

// passRelay is a relay that takes Plus passes of a key whose cap is
// capB, spending them at an issuer (its spent set in memory), and n passes
// for it: the tier caps scaled down.
func passRelay(t *testing.T, lim Limits, clk *clock, capB int64, n int) (*Rendezvous, pluspass.SignKey, [][]byte, *pluspass.Issuer) {
	t.Helper()
	k, err := pluspass.NewSignKey("plus", 1, clk.now().Add(30*24*time.Hour), capB)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := pluspass.OpenLedger("")
	is := pluspass.NewIssuer(map[string]pluspass.Store{"play": passPlay{}}, map[string]map[string]string{"play": {"plus": "plus"}}, l, map[string]int{"plus": 20}, k)
	blinded, ps, err := pluspass.Request(k.Key, n)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := is.Issue(context.Background(), "play", "plus", "order-1", k.Key.ID(), blinded)
	if err != nil {
		t.Fatal(err)
	}
	var toks [][]byte
	for i, s := range sigs {
		tok, err := ps[i].Finalize(s)
		if err != nil {
			t.Fatal(err)
		}
		toks = append(toks, tok)
	}
	sp, _ := pluspass.OpenSpent("")
	is.Now = clk.now
	if err := is.UseSpent(sp); err != nil {
		t.Fatal(err)
	}
	r := NewRendezvous(lim, clk.now)
	r.Passes = relayVerifier(t, clk, is, k.Key)
	return r, k, toks, is
}

// relayVerifier is a relay's check of keys, spending at is.
func relayVerifier(t *testing.T, clk *clock, is pluspass.Spender, keys ...pluspass.Key) *pluspass.Verifier {
	t.Helper()
	v, err := pluspass.NewVerifier(keys, is)
	if err != nil {
		t.Fatal(err)
	}
	v.Now = clk.now
	return v
}

// Share ids: each share's own, the same on every retry of it.
var sh1, sh2, sh3 = [16]byte{1}, [16]byte{2}, [16]byte{3}

// sendN sends n records on an open share; the receiver drains them.
func sendN(t *testing.T, r *Rendezvous, o Opened, n int) error {
	t.Helper()
	mb, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	confirm(t, o.Mailbox, mb)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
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

// TestPlusShareCarriesItsTierCap (scaled: the free cap 4 records, Plus 10,
// the day 6): a Plus share passes the free cap and the source's day budget,
// and stops at its tier's cap; a share without a pass stops at the free cap.
func TestPlusShareCarriesItsTierCap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		lim := Limits{Cap: 4 * MaxFrame, DayBytes: 6 * MaxFrame, PerHour: 30, Channels: 9, Sources: 9, Sessions: 99, Queued: 1 << 20}
		r, _, toks, _ := passRelay(t, lim, clk, 10*MaxFrame, 2)
		o, err := r.OpenPass(KindShare, ipA, 9*MaxFrame, toks[0], sh1, At{})
		if err != nil {
			t.Fatal(err)
		}
		if err := sendN(t, r, o, 10); err != nil {
			t.Fatalf("a Plus share of its tier's cap: %v", err)
		}
		o, _ = r.OpenPass(KindShare, ipA, 0, toks[1], sh2, At{})
		err = sendN(t, r, o, 11)
		wantRefusal(t, "a Plus share past its cap", err, "the most one plus share carries", "send the rest in parts of at most")
		err = send0(t, r, 5)
		wantRefusal(t, "a free share past the free cap", err, "without an account")
	})
}

// TestPassRefusals: a spent, forged or expired pass, or any pass at a
// relay that takes none, is ErrPass and opens nothing; a share over its
// tier's cap is refused at open and its pass kept.
func TestPassRefusals(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r, k, toks, _ := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 3)
	_, err := r.OpenPass(KindShare, ipA, 11*MaxFrame, toks[0], sh1, At{})
	wantRefusal(t, "over its tier's cap", err, "a plus share carries at most", "the pass is kept")
	if _, err := r.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{}); err != nil {
		t.Fatalf("the kept pass: %v", err)
	}
	refused := func(what string, pass []byte, want string) {
		t.Helper()
		n := len(r.bySID)
		_, err := r.OpenPass(KindShare, ipA, 0, pass, sh2, At{})
		if !errors.Is(err, ErrPass) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v, want ErrPass saying %q", what, err, want)
		}
		if len(r.bySID) > n {
			t.Fatalf("%s opened a session", what)
		}
	}
	refused("a spent pass", toks[0], "already used")
	forged := append([]byte(nil), toks[1]...)
	forged[len(forged)-1] ^= 1
	refused("a forged pass", forged, "not signed by a published key")
	_, _, other, _ := passRelay(t, DefaultLimits, clk, MaxFrame, 1)
	refused("another key's pass", other[0], "not signed by a published key")
	clk.add(k.Expires.Sub(clk.now()))
	refused("an expired key's pass", toks[1], "expired")
	r.Passes = nil
	refused("a relay that takes no passes", toks[2], "takes no Plus passes")
}

// TestPassOverHTTP: the pass and its share id travel in open's body; a
// retry of the share opens again (idempotent), and a refusal comes back to
// the client as ErrPass with the relay's reason.
func TestPassOverHTTP(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r, _, toks, _ := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 1)
		rv, c := memRelayAt(t, DefaultLimits, clk.now)
		rv.Passes = r.Passes
		if _, err := c.OpenPass(context.Background(), KindShare, 0, toks[0], sh1); err != nil {
			t.Fatal(err)
		}
		if _, err := c.OpenPass(context.Background(), KindShare, 0, toks[0], sh1); err != nil {
			t.Fatalf("a retry of the share over HTTP: %v", err)
		}
		_, err := c.OpenPass(context.Background(), KindShare, 0, toks[0], sh2)
		if !errors.Is(err, ErrPass) || !strings.Contains(err.Error(), "already used") {
			t.Fatalf("a spent pass over HTTP: %v", err)
		}
	})
}

// TestPassNotHere (spec/PlusPass.tla Ask "not here"): a
// relay that does not take the pass's tier answers ErrNotHere (notice 19),
// not ErrPass (drop the pass) nor ErrBusy (full): nothing opens, nothing
// is spent, and the client keeps the pass for a relay that takes it.
func TestPassNotHere(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r, k, toks, is := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 1)
		one, err := pluspass.NewSignKey("oneoff", 1, clk.now().Add(30*24*time.Hour), MaxFrame)
		if err != nil {
			t.Fatal(err)
		}
		v := relayVerifier(t, clk, is, k.Key, one.Key)
		if err := v.Accept([]string{"oneoff"}); err != nil {
			t.Fatal(err)
		}
		r.Passes = v
		_, err = r.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{})
		if !errors.Is(err, ErrNotHere) || errors.Is(err, ErrPass) || errors.Is(err, ErrBusy) || len(r.bySID) != 0 {
			t.Fatalf("a tier the relay does not take: %v (%d sessions), want ErrNotHere alone and nothing opened", err, len(r.bySID))
		}
		if !strings.Contains(err.Error(), "next listed relay") {
			t.Fatalf("ErrNotHere names no next step: %v", err)
		}
		if n, _ := noticeOf(err); n != NoticeNotHere || NoticeNotHere != 19 || !errors.Is(errOf(NoticeNotHere, ""), ErrNotHere) || HTTPStatus(err) != http.StatusServiceUnavailable {
			t.Fatalf("ErrNotHere's notice: %d (want 19 both ways, 503)", n)
		}
		rv, c := memRelayAt(t, DefaultLimits, clk.now)
		rv.Passes = v
		if _, err := c.OpenPass(context.Background(), KindShare, 0, toks[0], sh1); !errors.Is(err, ErrNotHere) {
			t.Fatalf("over HTTP: %v, want ErrNotHere", err)
		}
		if err := v.Accept(nil); err != nil {
			t.Fatal(err)
		}
		if _, err := c.OpenPass(context.Background(), KindShare, 0, toks[0], sh1); err != nil {
			t.Fatalf("the kept pass where its tier is taken: %v", err)
		}
	})
}
