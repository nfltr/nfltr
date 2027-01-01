// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pluspass

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
)

// clockLedger is a file ledger at path whose clock is *now.
func clockLedger(t *testing.T, path string, now *time.Time) *FileLedger {
	t.Helper()
	l, err := openLedgerAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func openLedgerAt(path string, now *time.Time) (*FileLedger, error) {
	return openLedger(orgaudit.OS, path, "", func() time.Time { return *now })
}

// bt is a batch digest of its own for s.
func bt(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func fileHas(t *testing.T, path, s string) bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(b), s)
}

// The order id and its count stay until Retention after the purchase's
// end, and not a nanosecond longer (mutants: deleted early, never deleted).
func TestLedgerDeletesAtRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger")
	now := t0
	end := t0.Add(30 * 24 * time.Hour)
	l := clockLedger(t, path, &now)
	if g, err := l.Take("play|GPA.9", nil, "plus|1", bt("play|GPA.9"), 5, 20, end); err != nil || g != 5 {
		t.Fatalf("take: %d, %v", g, err)
	}
	now = end.Add(Retention - time.Nanosecond)
	if err := l.Prune(); err != nil {
		t.Fatal(err)
	}
	if l.n["play|GPA.9"]["plus|1"] != 5 || !fileHas(t, path, "GPA.9") {
		t.Fatal("deleted before Retention after the purchase's end")
	}
	now = end.Add(Retention)
	if err := l.Prune(); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.end["play|GPA.9"]; ok || l.n["play|GPA.9"] != nil || fileHas(t, path, "GPA.9") {
		t.Fatal("the order id is kept past Retention after the purchase's end")
	}
}

// A refund ends the purchase early: its retention runs from the refund,
// not from the paid period's end. A purchase the ledger never held is not
// recorded by its refund.
func TestLedgerRefund(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger")
	now := t0
	l := clockLedger(t, path, &now)
	pk, _ := keys(t)
	refunded := t0.Add(time.Hour)
	play := fakePlay{"tok": {ID: "GPA.7", Product: "plus_monthly", Active: true, Ends: t0.Add(30 * 24 * time.Hour)}}
	is := NewIssuer(map[string]Store{"play": play}, map[string]map[string]string{"play": {"plus_monthly": "plus"}}, l, map[string]int{"plus": 20}, pk)
	if _, err := passes(t, is, "plus_monthly", "tok", 2); err != nil {
		t.Fatal(err)
	}
	play["tok"] = Purchase{ID: "GPA.7", Product: "plus_monthly", Active: false, Ends: refunded}
	play["never"] = Purchase{ID: "GPA.8", Product: "plus_monthly", Active: false, Ends: refunded}
	for _, tok := range []string{"tok", "never"} {
		blinded, _, _ := Request(pk.Key, 1)
		if _, _, err := is.Issue(ctx, "play", "plus_monthly", tok, pk.ID(), blinded); !errors.Is(err, ErrNotActive) {
			t.Fatalf("a refunded purchase: %v", err)
		}
	}
	if fileHas(t, path, "GPA.8") {
		t.Fatal("a refund recorded an order id the ledger never held")
	}
	now = refunded.Add(Retention)
	if err := l.Prune(); err != nil {
		t.Fatal(err)
	}
	if fileHas(t, path, "GPA.7") {
		t.Fatal("a refunded purchase is kept past Retention after its refund")
	}
}

// Grants and ends survive a restart; a restart past the deadline deletes;
// a clock stepped back after that brings nothing back and never restarts
// the purchase's count from zero.
func TestLedgerRestartAndClockStepBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger")
	now := t0
	end := t0.Add(7 * 24 * time.Hour)
	l := clockLedger(t, path, &now)
	if g, _ := l.Take("play|GPA.5", nil, "oneoff", bt("play|GPA.5"), 1, 1, end); g != 1 {
		t.Fatal("first grant")
	}
	l = clockLedger(t, path, &now) // restart
	if g, err := l.Take("play|GPA.5", nil, "oneoff", bt("another"), 1, 1, end); g != 0 || err != nil {
		t.Fatalf("a restart forgot a grant: %d, %v", g, err)
	}
	if !l.end["play|GPA.5"].Equal(end) {
		t.Fatal("a restart forgot the purchase's end")
	}
	now = end.Add(Retention)
	l = clockLedger(t, path, &now) // restart past the deadline: deleted at open
	if fileHas(t, path, "GPA.5") || l.n["play|GPA.5"] != nil {
		t.Fatal("not deleted at a start past its deadline")
	}
	now = t0 // the clock stepped back
	l = clockLedger(t, path, &now)
	if l.n["play|GPA.5"] != nil {
		t.Fatal("a clock stepped back resurrected a deleted purchase")
	}
	if g, err := l.Take("play|GPA.5", nil, "oneoff", bt("a third"), 1, 1, end); g != 0 || !errors.Is(err, ErrNotActive) {
		t.Fatalf("a deleted purchase's count restarted from zero: %d, %v", g, err)
	}
	// A clock stepped back deletes nothing early.
	if g, _ := l.Take("play|GPA.6", nil, "oneoff", bt("play|GPA.6"), 1, 1, t0.Add(Retention)); g != 1 {
		t.Fatal("a later purchase")
	}
	now = t0.Add(-24 * time.Hour)
	if err := l.Prune(); err != nil || !fileHas(t, path, "GPA.6") {
		t.Fatalf("a clock stepped back deleted early: %v", err)
	}
}

// A grant whose write fails is an error and is not applied.
func TestLedgerFailedWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger")
	now := t0
	l := clockLedger(t, path, &now)
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600) //nolint:errcheck
	if g, err := l.Take("play|GPA.4", nil, "oneoff", bt("play|GPA.4"), 1, 1, t0); err == nil || g != 0 || l.n["play|GPA.4"] != nil || !l.end["play|GPA.4"].IsZero() {
		t.Fatalf("a failed write: %d, %v (applied: %v)", g, err, l.n)
	}
}

// A line that is no grant, end or watermark refuses the start; so does a
// grant with no end (it could never be deleted).
func TestLedgerRefusesABadLine(t *testing.T) {
	for _, body := range []string{"junk\n", "3 plus|1 play|GPA.1\n"} {
		path := filepath.Join(t.TempDir(), "ledger")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenLedger(path); err == nil || !strings.Contains(err.Error(), "line 1") {
			t.Fatalf("%q: %v, want a refusal naming line 1", body, err)
		}
	}
}

// An active Plus purchase whose store gives no end is refused: its record
// could not be deleted on time.
func TestIssuerNeedsAnEnd(t *testing.T) {
	pk, _ := keys(t)
	is := NewIssuer(map[string]Store{"play": fakePlay{"x": {ID: "o", Product: "p", Active: true}}}, map[string]map[string]string{"play": {"p": "plus"}}, mustLedger(t), map[string]int{"plus": 1}, pk)
	blinded, _, _ := Request(pk.Key, 1)
	if _, _, err := is.Issue(ctx, "play", "p", "x", pk.ID(), blinded); err == nil || !strings.Contains(err.Error(), "Purchase.Ends") {
		t.Fatalf("no end: %v", err)
	}
}
