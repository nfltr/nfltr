// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
	"github.com/nfltr/nfltr/relay/client/orgaudit/crashfs"
)

// powerFS is a crashfs whose power goes at its left-th write step: that
// step and all later ones fail.
type powerFS struct {
	*crashfs.FS
	left int
}

var errPower = errors.New("the power went")

func (p *powerFS) step() error {
	if p.left--; p.left < 0 {
		return errPower
	}
	return nil
}

func (p *powerFS) OpenFile(name string, flag int, perm os.FileMode) (orgaudit.File, error) {
	if flag != os.O_RDONLY {
		if err := p.step(); err != nil {
			return nil, err
		}
	}
	f, err := p.FS.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	return powerFile{f, p}, nil
}

func (p *powerFS) Rename(a, b string) error {
	if err := p.step(); err != nil {
		return err
	}
	return p.FS.Rename(a, b)
}

func (p *powerFS) SyncDir(d string) error {
	if err := p.step(); err != nil {
		return err
	}
	return p.FS.SyncDir(d)
}

type powerFile struct {
	orgaudit.File
	p *powerFS
}

func (f powerFile) Write(b []byte) (int, error) {
	if err := f.p.step(); err != nil {
		return 0, err
	}
	return f.File.Write(b)
}

func (f powerFile) Sync() error {
	if err := f.p.step(); err != nil {
		return err
	}
	return f.File.Sync()
}

func (f powerFile) Truncate(n int64) error {
	if f.p.left < 0 {
		return errPower
	}
	return f.File.Truncate(n)
}

// markedIssuer is issuer(t, ...) on x with a marked ledger and spent set.
func markedIssuer(t *testing.T, x orgaudit.FS) (*Issuer, *FileLedger, error) {
	t.Helper()
	l, err := openLedger(x, "/d/ledger", "/m/ledger", func() time.Time { return t0 })
	if err != nil {
		return nil, nil, err
	}
	sp, err := openSpent(x, "/d/spent", "/m/spent")
	if err != nil {
		return nil, nil, err
	}
	is := issuer(t, l)
	is.Now = func() time.Time { return t0 }
	return is, l, is.UseSpent(sp)
}

// A paid request is never lost and never counted twice, whatever step of
// the issuer's start or grant the power went at: the client's same request
// gets its passes, and the budget lost exactly them (spec/PlusLedger.tla
// GrantKept, LiveWithinBudget).
func TestIssueCrashAtEveryStep(t *testing.T) {
	t.Parallel()
	pk, _ := keys(t)
	blinded, ps, err := RequestSeed(pk.Key, 3, [32]byte{7})
	if err != nil {
		t.Fatal(err)
	}
	for left, done := 0, false; !done; left++ {
		x := &crashfs.FS{}
		p := &powerFS{x, left}
		if is, _, err := markedIssuer(t, p); err == nil {
			_, _, err = is.Issue(ctx, "play", "plus_monthly", "tok-plus", pk.ID(), blinded)
			done = err == nil
		}
		x.Crash()
		is, l, err := markedIssuer(t, x)
		if err != nil {
			t.Fatalf("step %d: the issuer does not start again: %v", left, err)
		}
		_, sigs, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", pk.ID(), blinded)
		if err != nil || len(sigs) != 3 {
			t.Fatalf("step %d: the retry got %d passes, %v", left, len(sigs), err)
		}
		for i := range sigs {
			if _, err := ps[i].Finalize(sigs[i]); err != nil {
				t.Fatalf("step %d: %v", left, err)
			}
		}
		if n := l.n["play|GPA.1"]["plus|"+t0.Format("2006-01")]; n != 3 {
			t.Fatalf("step %d: %d passes counted, want 3", left, n)
		}
		if left > 200 {
			t.Fatal("the grant never ended")
		}
	}
}

// A retry of the request that took the month's last passes gets them.
func TestRetryAtTheBudget(t *testing.T) {
	t.Parallel()
	is := issuer(t, nil)
	k := keyOf(is, "plus")
	b, _, _ := Request(k, 20)
	_, first, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", k.ID(), b)
	if err != nil {
		t.Fatal(err)
	}
	_, again, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", k.ID(), b)
	if err != nil || len(again) != 20 || !bytes.Equal(first[19], again[19]) {
		t.Fatalf("the retry: %d passes, %v", len(again), err)
	}
	if _, _, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", k.ID(), b[:1]); !errors.Is(err, ErrBudget) {
		t.Fatalf("another request: %v", err)
	}
}

// The spent set at every step of a spend: after the restart the issuer
// starts, and a pass answered ok is taken for no other share.
func TestSpendCrashAtEveryStep(t *testing.T) {
	t.Parallel()
	toks, err := passes(t, issuer(t, nil), "plus_monthly", "tok-plus", 1)
	if err != nil {
		t.Fatal(err)
	}
	for left, done := 0, false; !done; left++ {
		x := &crashfs.FS{}
		if is, _, err := markedIssuer(t, &powerFS{x, left}); err == nil {
			_, _, err = is.Spend(ctx, toks[0], sh1, relayA)
			done = err == nil
		}
		x.Crash()
		is, _, err := markedIssuer(t, x)
		if err != nil {
			t.Fatalf("step %d: the issuer does not start again: %v", left, err)
		}
		if _, _, err := is.Spend(ctx, toks[0], sh1, relayA); err != nil {
			t.Fatalf("step %d: the retry: %v", left, err)
		}
		if _, _, err := is.Spend(ctx, toks[0], sh2, relayA); !errors.Is(err, ErrSpent) {
			t.Fatalf("step %d: another share: %v, want ErrSpent", left, err)
		}
		if left > 200 {
			t.Fatal("the spend never ended")
		}
	}
}

// Neither file is taken once it is older than its mark, gone, or changed
// (spec/PlusLedger.tla Older).
func TestAnOlderFileRefusesTheStart(t *testing.T) {
	t.Parallel()
	pk, _ := keys(t)
	x := &crashfs.FS{}
	is, _, err := markedIssuer(t, x)
	if err != nil {
		t.Fatal(err)
	}
	past := map[string][][]byte{}
	var toks [][]byte
	for i := range 3 {
		for _, f := range []string{"/d/ledger", "/d/spent"} {
			b, err := x.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			past[f] = append(past[f], b)
		}
		blinded, ps, _ := Request(pk.Key, 1)
		_, sigs, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", pk.ID(), blinded)
		if err != nil {
			t.Fatal(err)
		}
		tok, _ := ps[0].Finalize(sigs[0])
		toks = append(toks, tok)
		if _, _, err := is.Spend(ctx, toks[i], sh1, relayA); err != nil {
			t.Fatal(err)
		}
	}
	for f, olds := range past {
		now, _ := x.ReadFile(f)
		changed := bytes.Replace(now, []byte("0"), []byte("1"), 1)
		for i, b := range append(olds, changed) {
			x.WriteFile(f, b)
			if _, _, err := markedIssuer(t, x); !errors.Is(err, ErrOlder) {
				t.Fatalf("%s, copy %d: %v, want ErrOlder", f, i, err)
			}
		}
		if err := errors.Join(x.Remove(f), x.SyncDir(filepath.Dir(f))); err != nil {
			t.Fatal(err)
		}
		if _, _, err := markedIssuer(t, x); !errors.Is(err, ErrOlder) {
			t.Fatalf("%s gone: %v, want ErrOlder", f, err)
		}
		x.WriteFile(f, now)
		if _, _, err := markedIssuer(t, x); err != nil {
			t.Fatalf("%s back as it was: %v", f, err)
		}
	}
}

// A prune replaces the ledger: at every step of it the power may go, and
// the issuer starts again with the live purchase's count.
func TestPruneCrashAtEveryStep(t *testing.T) {
	t.Parallel()
	for left, done := 0, false; !done; left++ {
		x := &crashfs.FS{}
		now := t0
		clock := func() time.Time { return now }
		l, err := openLedger(x, "/d/ledger", "/m/ledger", clock)
		if err != nil {
			t.Fatal(err)
		}
		_, err1 := l.Take("play|old", nil, "plus|a", bt("a"), 2, 20, t0)
		_, err2 := l.Take("play|new", nil, "plus|a", bt("b"), 3, 20, t0.Add(Retention))
		if err := errors.Join(err1, err2); err != nil {
			t.Fatal(err)
		}
		now = t0.Add(Retention)
		l.file.fs = &powerFS{x, left}
		done = l.Prune() == nil
		x.Crash()
		if l, err = openLedger(x, "/d/ledger", "/m/ledger", clock); err != nil {
			t.Fatalf("step %d: %v", left, err)
		}
		if l.Granted("play|new", bt("b")) != 3 || l.Granted("play|old", bt("a")) != 0 {
			t.Fatalf("step %d: the counts are %v", left, l.n)
		}
		if _, err := l.Take("play|new", nil, "plus|a", bt("c"), 1, 20, t0.Add(Retention)); err != nil {
			t.Fatal(err)
		}
		if _, err := openLedger(x, "/d/ledger", "/m/ledger", clock); err != nil {
			t.Fatalf("step %d, after one more grant: %v", left, err)
		}
		if left > 200 {
			t.Fatal("the prune never ended")
		}
	}
}

// A failed write leaves the ledger usable and its mark right.
func TestMarkAfterAFailedWrite(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string]func(*crashfs.FS){
		"write": func(x *crashfs.FS) { x.FailWrite(errPower) },
		"sync":  func(x *crashfs.FS) { x.FailSync(errPower) },
	} {
		x := &crashfs.FS{}
		clock := func() time.Time { return t0 }
		l, err := openLedger(x, "/d/ledger", "/m/ledger", clock)
		if err != nil {
			t.Fatal(err)
		}
		fail(x)
		if _, err := l.Take("play|1", nil, "plus|a", bt("a"), 2, 20, t0); err == nil {
			t.Fatalf("%s: a grant that was not written was answered", name)
		}
		if n, err := l.Take("play|1", nil, "plus|a", bt("a"), 2, 20, t0); err != nil || n != 2 {
			t.Fatalf("%s: the retry: %d, %v", name, n, err)
		}
		if l, err = openLedger(x, "/d/ledger", "/m/ledger", clock); err != nil || l.n["play|1"]["plus|a"] != 2 {
			t.Fatalf("%s: after a restart: %v, %v", name, l, err)
		}
	}
}

// The budget is a calendar month's, whichever of the published keys the
// requests name: a key change in the month gives no second budget.
func TestBudgetIsAMonthsNotAKeys(t *testing.T) {
	t.Parallel()
	pk, _ := keys(t)
	next, err := NewSignKey("plus", 2, t0.Add(90*24*time.Hour), 1)
	if err != nil {
		t.Fatal(err)
	}
	is := issuer(t, nil)
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	is.Now = func() time.Time { return now }
	if err := is.SetKeys([]SignKey{pk, next}); err != nil {
		t.Fatal(err)
	}
	issue := func(k SignKey, n int) int {
		b, _, _ := Request(k.Key, n)
		_, sigs, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", k.ID(), b)
		if err != nil && !errors.Is(err, ErrBudget) {
			t.Fatal(err)
		}
		return len(sigs)
	}
	if got := issue(pk, 15) + issue(next, 15); got != 20 {
		t.Fatalf("%d passes in a month over two keys, want 20", got)
	}
	now = now.Add(2 * time.Hour)
	if got := issue(next, 15); got != 15 {
		t.Fatalf("the next month: %d passes, want 15", got)
	}
}

// A key left out of SetKeys is refused, for passes and for requests, and
// its records leave the file.
func TestSetKeysRetiresAKey(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "spent")
	is := spender(t, path)
	toks, err := passes(t, is, "plus_monthly", "tok-plus", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := is.Spend(ctx, toks[0], sh1, relayA); err != nil {
		t.Fatal(err)
	}
	old := keyOf(is, "plus")
	next, _ := NewSignKey("plus", 2, t0.Add(time.Hour), 1)
	if err := is.SetKeys([]SignKey{next}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := is.Spend(ctx, toks[1], sh1, relayA); !errors.Is(err, ErrForged) {
		t.Fatalf("a pass of a retired key: %v", err)
	}
	b, _, _ := Request(old, 1)
	if _, _, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", old.ID(), b); !errors.Is(err, ErrKey) {
		t.Fatalf("a request under a retired key: %v", err)
	}
	if f, _ := os.ReadFile(path); len(f) != 0 {
		t.Fatalf("the retired key's records are still in the file: %s", f)
	}
	// An expired key's, forgotten at a spend, go at the next change of keys.
	b, ps, _ := Request(next.Key, 1)
	_, sigs, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", next.ID(), b)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := ps[0].Finalize(sigs[0])
	if _, _, err := is.Spend(ctx, tok, sh1, relayA); err != nil {
		t.Fatal(err)
	}
	at(is, 2*time.Hour)
	if _, _, err := is.Spend(ctx, tok, sh1, relayA); !errors.Is(err, ErrExpired) {
		t.Fatalf("a pass of an expired key: %v", err)
	}
	last, _ := NewSignKey("plus", 3, t0.Add(9*time.Hour), 1)
	if err := is.SetKeys([]SignKey{last}); err != nil {
		t.Fatal(err)
	}
	if f, _ := os.ReadFile(path); !bytes.HasPrefix(f, []byte("w ")) || bytes.Count(f, []byte("\n")) != 1 {
		t.Fatalf("the expired key's records are still in the file: %s", f)
	}
}

// Nothing is counted for a request the issuer cannot sign.
func TestRefusedRequestsCountNothing(t *testing.T) {
	t.Parallel()
	is := issuer(t, nil)
	k := keyOf(is, "plus")
	other, _ := NewSignKey("plus", 9, t0.Add(time.Hour), 1)
	b, _, _ := Request(k, 1)
	if _, _, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", other.ID(), b); !errors.Is(err, ErrKey) {
		t.Fatalf("an unknown key: %v", err)
	}
	if _, _, err := is.Issue(ctx, "play", "plus_monthly", "tok-plus", k.ID(), [][]byte{b[0], []byte("short")}); err == nil {
		t.Fatal("a malformed blinded message was signed")
	}
	srv := httptest.NewServer(is)
	defer srv.Close()
	for want, key := range map[int][]byte{http.StatusBadRequest: nil, http.StatusConflict: kid(other.Key)} {
		body, _ := json.Marshal(IssueRequest{Store: "play", Product: "plus_monthly", PurchaseToken: "tok-plus", Key: key, Blinded: b})
		resp, err := http.Post(srv.URL, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("key %x: HTTP %d, want %d", key, resp.StatusCode, want)
		}
	}
	if l := is.ledger.(*FileLedger); len(l.n) != 0 {
		t.Fatalf("counted: %v", l.n)
	}
}

// The seed is the whole request: the same again byte for byte, another
// seed another request.
func TestRequestSeed(t *testing.T) {
	t.Parallel()
	pk, _ := keys(t)
	a, _, err := RequestSeed(pk.Key, 2, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := RequestSeed(pk.Key, 2, [32]byte{1})
	c, _, _ := RequestSeed(pk.Key, 2, [32]byte{2})
	if !bytes.Equal(a[0], b[0]) || !bytes.Equal(a[1], b[1]) || bytes.Equal(a[0], a[1]) || bytes.Equal(a[0], c[0]) {
		t.Fatal("RequestSeed is not a function of its seed")
	}
}

// A ledger that does not write is no refusal: 503, so the app keeps its
// request; the same request then gets its passes. A store's own no comes
// with its reason.
func TestALedgerThatDoesNotWriteIsNoRefusal(t *testing.T) {
	t.Parallel()
	x := &crashfs.FS{}
	is, l, err := markedIssuer(t, x)
	if err != nil {
		t.Fatal(err)
	}
	k := keyOf(is, "plus")
	b, _, _ := Request(k, 2)
	ask := func() (int, string) {
		body, _ := json.Marshal(IssueRequest{Store: "play", Product: "plus_monthly", PurchaseToken: "tok-plus", Key: kid(k), Blinded: b})
		w := httptest.NewRecorder()
		is.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)))
		return w.Code, w.Body.String()
	}
	x.FailSync(errPower)
	if c, text := ask(); c != http.StatusServiceUnavailable || strings.Contains(text, "/d/") {
		t.Fatalf("a ledger that did not write: %d %s", c, text)
	}
	if c, text := ask(); c != http.StatusOK || l.n["play|GPA.1"]["plus|"+t0.Format("2006-01")] != 2 {
		t.Fatalf("the same request again: %d %s, %v", c, text, l.n)
	}
	is.stores["play"] = refusing{fmt.Errorf("%w: a test purchase", ErrNotActive)}
	if c, text := ask(); c != http.StatusPaymentRequired || !strings.Contains(text, "a test purchase") {
		t.Fatalf("a store's no: %d %s", c, text)
	}
}

type refusing struct{ err error }

func (r refusing) Purchase(context.Context, string, string) (Purchase, error) {
	return Purchase{}, r.err
}

// A copy of the ledger is refused until it is adopted, and then counts
// what it held.
func TestAdoptLedger(t *testing.T) {
	t.Parallel()
	d := t.TempDir()
	path, mark := filepath.Join(d, "ledger"), filepath.Join(d, "mark")
	clock := func() time.Time { return t0 }
	if err := os.WriteFile(path, []byte(endLine("play|1", t0)+grantLine("play|1", bt("a"), grant{"plus|a", 7})+"3 plus|a torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLedgerMarked(path, mark, clock); !errors.Is(err, ErrOlder) {
		t.Fatalf("a copy with no mark: %v", err)
	}
	if err := AdoptLedger(path, mark, clock); err != nil {
		t.Fatal(err)
	}
	l, err := OpenLedgerMarked(path, mark, clock)
	if err != nil || l.n["play|1"]["plus|a"] != 7 {
		t.Fatalf("adopted: %v, %v", l, err)
	}
	if _, err := l.Take("play|1", nil, "plus|a", bt("b"), 1, 20, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLedgerMarked(path, mark, clock); err != nil {
		t.Fatalf("one grant later: %v", err)
	}
}
