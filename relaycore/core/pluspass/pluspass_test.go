// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePlay is the store: tokens it knows and their purchases.
type fakePlay map[string]Purchase

func (f fakePlay) Purchase(_ context.Context, product, token string) (Purchase, error) {
	if token == "down" {
		return Purchase{}, errors.New("unreachable")
	}
	return f[token], nil
}

var (
	keyOnce sync.Once
	plusKey SignKey
	oneKey  SignKey
	t0      = time.Now().UTC() // never a fixed date: make test-clock-skew runs it 400 days ahead
)

func keys(t testing.TB) (SignKey, SignKey) {
	keyOnce.Do(func() {
		var err error
		if plusKey, err = NewSignKey("plus", 1, t0.Add(60*24*time.Hour), 50_000_000_000); err != nil {
			t.Fatal(err)
		}
		if oneKey, err = NewSignKey("oneoff", 1, t0.Add(365*24*time.Hour), 250_000_000_000); err != nil {
			t.Fatal(err)
		}
	})
	return plusKey, oneKey
}

func issuer(t *testing.T, ledger Ledger) *Issuer {
	pk, ok := keys(t)
	play := fakePlay{
		"tok-plus": {ID: "GPA.1", Product: "plus_monthly", Active: true, Ends: t0.Add(30 * 24 * time.Hour)},
		"tok-old":  {ID: "GPA.2", Product: "plus_monthly", Active: false, Ends: t0.Add(-time.Hour)},
		"tok-one":  {ID: "GPA.3", Product: "oneoff_250", Active: true, Time: time.Now().Add(-6 * 24 * time.Hour)},
		"tok-late": {ID: "GPA.4", Product: "oneoff_250", Active: true, Time: time.Now().Add(-OneOffWindow - time.Minute)},
	}
	if ledger == nil {
		ledger, _ = OpenLedger("")
	}
	return NewIssuer(map[string]Store{"play": play}, map[string]map[string]string{"play": {"plus_monthly": "plus", "oneoff_250": "oneoff"}}, ledger, map[string]int{"plus": 20, "oneoff": 1}, pk, ok)
}

// keyOf is is's signing key of tier.
func keyOf(is *Issuer, tier string) Key {
	for _, k := range is.keys {
		if k.Tier == tier {
			return k.Key
		}
	}
	panic("no key of tier " + tier)
}

func kid(k Key) []byte { id := k.ID(); return id[:] }

// passes issues n passes for relay through the issuer's HTTP handler.
func passes(t *testing.T, is *Issuer, product, token string, n int) ([][]byte, error) {
	t.Helper()
	k := keyOf(is, is.products["play"][product])
	blinded, ps, err := Request(k, n)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(is)
	defer srv.Close()
	body, _ := json.Marshal(IssueRequest{Store: "play", Product: product, PurchaseToken: token, Key: kid(k), Blinded: blinded})
	resp, err := http.Post(srv.URL, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		_ = json.NewDecoder(resp.Body).Decode(&e)
		return nil, errors.New(e.Error)
	}
	var out IssueResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	var toks [][]byte
	for i, s := range out.Sigs {
		tok, err := ps[i].Finalize(s)
		if err != nil {
			t.Fatal(err)
		}
		toks = append(toks, tok)
	}
	return toks, nil
}

var (
	ctx      = context.Background()
	sh1, sh2 = [16]byte{1}, [16]byte{2}
	// relays' secrets (Verifier.secret)
	relayA, relayB, relayC = [32]byte{'a'}, [32]byte{'b'}, [32]byte{'c'}
)

// spender is the issuer of issuer(t, nil) keeping its spent set at path
// ("": in memory), its clock at t0.
func spender(t *testing.T, path string) *Issuer {
	t.Helper()
	sp, err := OpenSpent(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sp.Close() })
	is := issuer(t, nil)
	is.Now = func() time.Time { return t0 }
	if err := is.UseSpent(sp); err != nil {
		t.Fatal(err)
	}
	return is
}

// verifier is a relay's check spending at is.
func verifier(t *testing.T, is Spender) *Verifier {
	t.Helper()
	pk, ok := keys(t)
	v, err := NewVerifier([]Key{pk.Key, ok.Key}, is)
	if err != nil {
		t.Fatal(err)
	}
	v.Now = func() time.Time { return t0 }
	return v
}

// TestPassSpendsOnceForItsShare (spec/PlusPass.tla NoDoubleSpend,
// RetryKeepsPass): a pass spends at the issuer for one share; the same
// share again by its holder is ok (a retry), another share is ErrSpent
// (the holder lease's tests: lease_test.go).
func TestPassSpendsOnceForItsShare(t *testing.T) {
	is := spender(t, "")
	toks, err := passes(t, is, "plus_monthly", "tok-plus", 2)
	if err != nil || len(toks) != 2 {
		t.Fatalf("issue: %d passes, %v", len(toks), err)
	}
	if _, _, err := is.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	if _, _, err := is.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatalf("a retry of the share burned the pass: %v", err)
	}
	if _, _, err := is.Spend(ctx, toks[0], sh2, relayA); !errors.Is(err, ErrSpent) {
		t.Fatalf("a spent pass opened another share: %v", err)
	}
	if _, _, err := is.Spend(ctx, toks[1], sh2, relayA); err != nil {
		t.Fatalf("the second pass: %v", err)
	}
}

func TestForgedPassRefused(t *testing.T) {
	toks, err := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 1)
	if err != nil {
		t.Fatal(err)
	}
	v := spender(t, "")
	for i, mut := range []func([]byte){
		func(b []byte) { b[len(b)-1] ^= 1 }, // the signature
		func(b []byte) { b[5] ^= 1 },        // the nonce
		func(b []byte) { b[70] ^= 1 },       // the key id
	} {
		b := bytes.Clone(toks[0])
		mut(b)
		if _, _, err := v.Spend(ctx, b, sh1, relayA); !errors.Is(err, ErrForged) {
			t.Fatalf("forgery %d taken: %v", i, err)
		}
	}
	if _, _, err := v.Spend(ctx, toks[0][:10], sh1, relayA); !errors.Is(err, ErrForged) {
		t.Fatalf("a short pass: %v", err)
	}
	// Signed by a key the relay does not publish.
	other, _ := NewSignKey("plus", 1, t0.Add(time.Hour), 1)
	is := NewIssuer(map[string]Store{"play": fakePlay{"x": {ID: "o", Product: "p", Active: true, Ends: t0.Add(time.Hour)}}}, map[string]map[string]string{"play": {"p": "plus"}}, mustLedger(t), map[string]int{"plus": 1}, other)
	bad, _ := passes(t, is, "p", "x", 1)
	if _, _, err := v.Spend(ctx, bad[0], sh1, relayA); !errors.Is(err, ErrForged) {
		t.Fatalf("an unpublished key's pass: %v", err)
	}
}

func mustLedger(t *testing.T) *FileLedger {
	l, err := OpenLedger("")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestExpiredKeyRefusedAndForgotten(t *testing.T) {
	toks, _ := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 2)
	v := spender(t, "")
	if _, _, err := v.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	pk, _ := keys(t)
	if v.spent.Len(pk.ID()) != 1 {
		t.Fatal("not remembered")
	}
	v.Now = func() time.Time { return pk.Expires }
	if _, _, err := v.Spend(ctx, toks[1], sh1, relayA); !errors.Is(err, ErrExpired) {
		t.Fatalf("an expired key's pass: %v", err)
	}
	if v.spent.Len(pk.ID()) != 0 {
		t.Fatal("an expired key's nullifiers are kept (memory is not bounded)")
	}
}

func TestSpentSurvivesRestart(t *testing.T) {
	toks, _ := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 1)
	path := filepath.Join(t.TempDir(), "spent")
	v := spender(t, path)
	if _, _, err := v.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	_ = v.spent.Close()
	v = spender(t, path) // the issuer restarted
	if _, _, err := v.Spend(ctx, toks[0], sh2, relayA); !errors.Is(err, ErrSpent) {
		t.Fatalf("a restart forgot a spent pass: %v", err)
	}
	if _, _, err := v.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatalf("a restart forgot the pass's share (a retry burned it): %v", err)
	}
}

func TestSpentFull(t *testing.T) {
	toks, _ := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 2)
	v := spender(t, "")
	v.spent.Max = 1
	if _, _, err := v.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Spend(ctx, toks[1], sh2, relayA); !errors.Is(err, ErrFull) {
		t.Fatalf("past the bound: %v", err)
	}
}

func TestIssuerBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger")
	l, err := OpenLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	is := issuer(t, l)
	got := 0
	for range 2 {
		toks, err := passes(t, is, "plus_monthly", "tok-plus", 15)
		if err != nil {
			t.Fatal(err)
		}
		got += len(toks)
	}
	if got != 20 {
		t.Fatalf("Plus issued %d passes in an epoch, want 20 (1 TB / 50 GB)", got)
	}
	_ = l.Close()
	l, _ = OpenLedger(path) // the issuer restarted
	defer l.Close()
	is = issuer(t, l)
	if _, err := passes(t, is, "plus_monthly", "tok-plus", 1); err == nil || err.Error() != ErrBudget.Error() {
		t.Fatalf("past the budget after a restart: %v", err)
	}
	if toks, err := passes(t, is, "oneoff_250", "tok-one", 3); err != nil || len(toks) != 1 {
		t.Fatalf("one-off: %d passes, %v", len(toks), err)
	}
}

func TestIssuerRefusals(t *testing.T) {
	is := issuer(t, nil)
	for _, c := range []struct {
		store, product, token string
		want                  error
	}{
		{"play", "plus_monthly", "tok-old", ErrNotActive},
		{"play", "plus_monthly", "unknown", ErrNotActive},
		{"play", "oneoff_250", "tok-plus", ErrNotActive}, // a token of another product
		{"play", "gold", "tok-plus", ErrProduct},
		{"appstore", "plus_monthly", "tok-plus", ErrUnknownStore}, // a store not served (yet)
		{"", "plus_monthly", "tok-plus", ErrUnknownStore},         // an app from before the store field
		{"play", "plus_monthly", "down", ErrStore},
	} {
		k := keyOf(is, "plus")
		if c.product == "oneoff_250" {
			k = keyOf(is, "oneoff")
		}
		b, _, _ := Request(k, 1)
		if _, _, err := is.Issue(context.Background(), c.store, c.product, c.token, k.ID(), b); !errors.Is(err, c.want) {
			t.Fatalf("%s/%s/%s: %v, want %v", c.store, c.product, c.token, err, c.want)
		}
	}
	b, _, _ := Request(keyOf(is, "plus"), 1)
	if _, _, err := is.Issue(context.Background(), "appstore", "plus_monthly", "tok-plus", keyOf(is, "plus").ID(), b); err == nil || !strings.Contains(err.Error(), "serves play") {
		t.Fatalf("an unknown store's refusal names the stores served: %v", err)
	}
}

// TestIssuerOneOffWindow: a one-off pack is for one phone move: passes
// within 7 days of the store's purchase time, refused after, naming the
// next step (spec/PlusPass.tla OneOffInWindow).
func TestIssuerOneOffWindow(t *testing.T) {
	is := issuer(t, nil)
	if toks, err := passes(t, is, "oneoff_250", "tok-one", 1); err != nil || len(toks) != 1 {
		t.Fatalf("on day 6: %d passes, %v", len(toks), err)
	}
	if _, err := passes(t, is, "oneoff_250", "tok-late", 1); err == nil || err.Error() != ErrOneOffWindow.Error() {
		t.Fatalf("past 7 days: %v, want %v", err, ErrOneOffWindow)
	}
}

// The issuer signs with a key the client did not ask for (a key only this
// buyer gets would link its passes): Finalize refuses.
func TestFinalizeChecksTheKey(t *testing.T) {
	pk, _ := keys(t)
	_, ps, _ := Request(pk.Key, 1)
	other, _ := NewSignKey("plus", 1, t0, 1)
	b2, _, _ := Request(other.Key, 1)
	sig, _ := blindSigner(other).BlindSign(b2[0])
	if _, err := ps[0].Finalize(sig); err == nil {
		t.Fatal("a signature under another key was accepted")
	}
}

// TestRelayTakesOnlyItsTiers (spec/PlusPass.tla Ask "not
// here", AcceptedTierOnly, SpentOnlyAsked): a relay configured for some
// tiers refuses another tier's pass with ErrNotHere before the issuer is
// asked, so the same pass spends once a relay takes its tier.
func TestRelayTakesOnlyItsTiers(t *testing.T) {
	is := spender(t, "")
	toks, err := passes(t, is, "oneoff_250", "tok-one", 1)
	if err != nil {
		t.Fatal(err)
	}
	v := verifier(t, is)
	if err := v.Accept([]string{"plus"}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Check(toks[0]); !errors.Is(err, ErrNotHere) || !strings.Contains(err.Error(), "next listed relay") {
		t.Fatalf("a tier the relay does not take: %v, want ErrNotHere naming the next step", err)
	}
	_, one := keys(t)
	if n := is.spent.Len(one.ID()); n != 0 {
		t.Fatalf("a refused tier's pass was recorded spent (%d)", n)
	}
	if err := v.Accept(nil); err != nil { // the default: every tier of plus_keys
		t.Fatal(err)
	}
	if k, err := v.Check(toks[0]); err != nil || k.Tier != "oneoff" {
		t.Fatalf("the kept pass at a relay that takes its tier: %+v %v", k, err)
	}
	if _, _, err := v.Spend(ctx, toks[0], sh1); err != nil {
		t.Fatal(err)
	}
}

// TestAcceptRefusesAnUnknownTier: a typo in nf1.anon.plus_tiers would
// refuse every pass; it is refused at start, naming the published tiers.
func TestAcceptRefusesAnUnknownTier(t *testing.T) {
	is := spender(t, "")
	v := verifier(t, is)
	err := v.Accept([]string{"plus", "gold"})
	if err == nil || !strings.Contains(err.Error(), `"gold"`) || !strings.Contains(err.Error(), "oneoff, plus") {
		t.Fatalf("an unknown tier: %v, want a refusal naming it and the published tiers", err)
	}
	toks, _ := passes(t, is, "plus_monthly", "tok-plus", 1)
	if _, err := v.Check(toks[0]); err != nil { // the refused config changed nothing
		t.Fatalf("after a refused Accept: %v", err)
	}
}

// TestRelayCheckRefusesForgedAndExpired: the relay's own check refuses a
// forged or expired pass before it calls the issuer.
func TestRelayCheckRefusesForgedAndExpired(t *testing.T) {
	is := spender(t, "")
	toks, _ := passes(t, is, "plus_monthly", "tok-plus", 1)
	v := verifier(t, is)
	b := bytes.Clone(toks[0])
	b[len(b)-1] ^= 1
	if _, err := v.Check(b); !errors.Is(err, ErrForged) {
		t.Fatalf("a forgery: %v", err)
	}
	pk, _ := keys(t)
	v.Now = func() time.Time { return pk.Expires }
	if _, err := v.Check(toks[0]); !errors.Is(err, ErrExpired) {
		t.Fatalf("an expired key's pass: %v", err)
	}
	if _, err := NewVerifier([]Key{pk.Key}, nil); err == nil || !strings.Contains(err.Error(), "nf1.anon.plus_issuer") {
		t.Fatalf("a relay without an issuer: %v, want a refusal naming nf1.anon.plus_issuer", err)
	}
}

// TestIssuerClientOverHTTP (spec/PlusPass.tla Serve, Deliver, Timeout): a
// relay's spend through ServeSpend: ok, ok again for the same share, the
// issuer's refusal by its code; an issuer that is down, slow or answers a
// 5xx is ErrIssuerDown (fail closed), naming the next step.
func TestIssuerClientOverHTTP(t *testing.T) {
	is := spender(t, "")
	toks, _ := passes(t, is, "plus_monthly", "tok-plus", 1)
	srv := httptest.NewServer(http.HandlerFunc(is.ServeSpend))
	defer srv.Close()
	c := IssuerClient{URL: srv.URL}
	if _, _, err := c.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatalf("a retry: %v", err)
	}
	if _, _, err := c.Spend(ctx, toks[0], sh2, relayA); !errors.Is(err, ErrSpent) {
		t.Fatalf("another share: %v, want ErrSpent", err)
	}
	b := bytes.Clone(toks[0])
	b[len(b)-1] ^= 1
	if _, _, err := c.Spend(ctx, b, sh1, relayA); !errors.Is(err, ErrForged) {
		t.Fatalf("a forgery: %v, want ErrForged", err)
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer down.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer hang.Close()
	defer close(release)
	noSet := httptest.NewServer(http.HandlerFunc(issuer(t, nil).ServeSpend))
	defer noSet.Close()
	hctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	for name, f := range map[string]func() error{
		"5xx":     func() error { _, _, err := IssuerClient{URL: down.URL}.Spend(ctx, toks[0], sh1, relayA); return err },
		"refused": func() error { _, _, err := IssuerClient{URL: gone.URL}.Spend(ctx, toks[0], sh1, relayA); return err },
		"slow":    func() error { _, _, err := IssuerClient{URL: hang.URL}.Spend(hctx, toks[0], sh1, relayA); return err },
		"no set":  func() error { _, _, err := IssuerClient{URL: noSet.URL}.Spend(ctx, toks[0], sh1, relayA); return err },
	} {
		if err := f(); !errors.Is(err, ErrIssuerDown) || !strings.Contains(err.Error(), "share again in a minute") {
			t.Fatalf("%s: %v, want ErrIssuerDown naming the next step", name, err)
		}
	}
}

// TestIssuerReissueReserved: the issue request's reissue
// field is part of the frozen wire; this issuer serves none (a pass names
// no relay) and says what to do instead, signing nothing.
func TestIssuerReissueReserved(t *testing.T) {
	is := issuer(t, nil)
	b, _, _ := Request(keyOf(is, "plus"), 1)
	body, _ := json.Marshal(IssueRequest{Store: "play", Product: "plus_monthly", PurchaseToken: "tok-plus", Key: kid(keyOf(is, "plus")), Blinded: b, Reissue: [][]byte{make([]byte, TokenLen)}})
	if !bytes.Contains(body, []byte(`"reissue":`)) {
		t.Fatalf("the wire name of the reissue field: %s", body)
	}
	srv := httptest.NewServer(is)
	defer srv.Close()
	resp, err := http.Post(srv.URL, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var e struct{ Error string }
	_ = json.NewDecoder(resp.Body).Decode(&e)
	if resp.StatusCode != http.StatusNotImplemented || e.Error != ErrNoReissue.Error() {
		t.Fatalf("reissue: %d %q, want 501 %q", resp.StatusCode, e.Error, ErrNoReissue)
	}
	if toks, err := passes(t, is, "plus_monthly", "tok-plus", 20); err != nil || len(toks) != 20 {
		t.Fatalf("the refused reissue took from the budget: %d passes, %v", len(toks), err)
	}
}

// An issuer whose clock ran past a key's expiry forgets the key's spent
// passes; when the clock steps back, the watermark (fsynced to the spent
// file before they go) refuses every pass of that key, also after a
// restart (finding F3).
func TestWatermarkRefusesAPrunedPassAfterTheClockStepsBack(t *testing.T) {
	toks, _ := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 3)
	path := filepath.Join(t.TempDir(), "spent")
	v := spender(t, path)
	if _, _, err := v.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	pk, _ := keys(t)
	v.Now = func() time.Time { return pk.Expires } // the clock ran ahead
	if _, _, err := v.Spend(ctx, toks[1], sh1, relayA); !errors.Is(err, ErrExpired) {
		t.Fatalf("an expired key's pass: %v", err)
	}
	v.Now = func() time.Time { return t0 } // and stepped back
	if _, _, err := v.Spend(ctx, toks[0], sh2, relayA); !errors.Is(err, ErrExpired) {
		t.Fatalf("the pruned pass was taken again after the clock stepped back: %v", err)
	}
	_ = v.spent.Close()
	v = spender(t, path) // the issuer restarted
	for i, tok := range toks {
		if _, _, err := v.Spend(ctx, tok, sh1, relayA); !errors.Is(err, ErrExpired) {
			t.Fatalf("after a restart, pass %d of the pruned key: %v", i, err)
		}
	}
}
