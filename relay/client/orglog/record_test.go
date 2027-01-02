// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"errors"
	"regexp"
	"testing"
)

// rotated is a log rotated to kRoot2 by kRec1, with its record.
func rotated(t *testing.T) (*fx, Record) {
	t.Helper()
	f := newOrg(t)
	f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	r, ok := f.log.Record()
	if !ok || r.Rotate == nil {
		t.Fatalf("the log's record: %v, rotate %q", ok, r.Rotate)
	}
	return f, r
}

// A record is checked alone: the genesis and the newest rotate entry name
// the root, its position and the genesis id, with no other line of the
// log; an organisation that never rotated has its genesis alone.
func TestRecordNamesTheRootAndItsPosition(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	r, ok := f.log.Record()
	if !ok || r.Rotate != nil {
		t.Fatalf("a log never rotated: record %v, rotate %q", ok, r.Rotate)
	}
	at, err := CheckRecord(r)
	if err != nil || at.N != 0 || at.Key != kid(t, kRoot) || at.Org != f.log.Org() {
		t.Fatalf("the genesis alone: %+v, %v", at, err)
	}
	_, n := f.log.Head()
	f, r = rotated(t)
	at, err = CheckRecord(r)
	if err != nil || at.N != n+1 || at.Key != kid(t, kRoot2) || at.Org != f.log.Org() {
		t.Fatalf("after a rotation: %+v, %v; want position %d, root %s", at, err, n+1, short(kid(t, kRoot2)))
	}
	if k, _ := KeyID(at.First); k != kid(t, kRoot) {
		t.Fatalf("the record's first root is %s, want the genesis's", short(k))
	}
	// A second rotation: the log's record is the newest, taken without the
	// first (PartnerRoot.tla Converges, mutant chain-step-only).
	f.must(kRec2, OpRotate, Rotate{Root: enc(t, kNew)})
	r2, _ := f.log.Record()
	at2, err := CheckRecord(r2)
	if err != nil || at2.N <= at.N || at2.Key != kid(t, kNew) {
		t.Fatalf("the second rotation alone: %+v, %v", at2, err)
	}
	got, root, ok := RecordOf(f.log.Org(), f.log.Lines())
	if !ok || !bytes.Equal(got.Rotate, r2.Rotate) || root.N != at2.N {
		t.Fatalf("RecordOf the log's lines: %v, position %d, want the newest rotation's %d", ok, root.N, at2.N)
	}
}

// A rotate entry counts only under a recovery key of the record's own
// genesis, with that genesis's id: the root held, another log's recovery
// key and a rotation of another log of the same owner are each refused
// (partnerroot.pv mutants rotate-by-root, gid-unbound; PartnerRoot.tla
// VouchedOnly, mutant old-root-vouches).
func TestRecordOnlyTheRecoveryKeyRotates(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	g := f.log.Chain()[0]
	rot := func(s crypto.Signer, root crypto.Signer) []byte {
		return f.sign(s, OpRotate, Rotate{Root: enc(t, root)})
	}
	for name, line := range map[string][]byte{
		"the root held signs its successor": rot(kRoot, kRoot2),
		"an admin's key":                    rot(kAdmin, kRoot2),
		"a key of no entry":                 rot(kIss, kRoot2),
		"to a recovery key":                 rot(kRec1, kRec2),
		"to the genesis's own root":         rot(kRec1, kRoot),
		"a machine add":                     f.sign(kRoot, OpPersonAdd, PersonAdd{Email: "x@example.com"}),
	} {
		if at, err := CheckRecord(Record{Genesis: g, Rotate: line}); err == nil {
			t.Errorf("%s: taken as a rotation to %s", name, short(at.Key))
		}
		if _, root, _ := RecordOf(f.log.Org(), [][]byte{g, line}); root.N != 0 {
			t.Errorf("%s: RecordOf took it, position %d", name, root.N)
		}
	}
	// A recovery key's rotate entry carrying the signature of another of
	// its entries is no rotation.
	sig := regexp.MustCompile(`"sig":"[^"]*"`)
	good, also := rot(kRec1, kRoot2), rot(kRec1, kAna)
	if _, err := CheckRecord(Record{Genesis: g, Rotate: sig.ReplaceAll(good, sig.Find(also))}); err == nil {
		t.Error("a rotate entry with another entry's signature was taken")
	}
	// The owner's other organisation, the same recovery keys: its rotation
	// is not this one's.
	body, _ := Body(Genesis{Name: "other", Root: enc(t, kAna), Recovery: []string{enc(t, kRec1), enc(t, kRec2)}, Domains: []string{"example.org"}})
	og, err := Sign(kAna, Entry{V: 1, N: 1, Prev: ZeroID, Op: OpGenesis, At: at, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	other := &fx{t: t, log: New(id(t, og))}
	if err := other.log.Append(og, t0); err != nil {
		t.Fatal(err)
	}
	theirs := other.sign(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	if _, err := CheckRecord(Record{Genesis: og, Rotate: theirs}); err != nil {
		t.Fatalf("the other organisation's own record: %v", err)
	}
	if _, err := CheckRecord(Record{Genesis: g, Rotate: theirs}); !errors.Is(err, ErrAuthority) {
		t.Fatalf("another log's rotation under this genesis: %v, want ErrAuthority", err)
	}
	// A genesis its own root did not sign is no genesis.
	forged, err := Sign(kAna, Entry{V: 1, N: 1, Prev: ZeroID, Op: OpGenesis, At: at, Body: mustBody(t, Genesis{Name: "example", Root: enc(t, kRoot), Recovery: []string{enc(t, kAna2), enc(t, kBob)}, Domains: []string{"example.com"}})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckRecord(Record{Genesis: forged}); err == nil {
		t.Fatal("a genesis another key than its root signed was taken")
	}
	if _, err := CheckRecord(Record{Genesis: rot(kRec1, kRoot2)}); err == nil {
		t.Fatal("a rotate entry was taken as a genesis")
	}
}

func mustBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := Body(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
