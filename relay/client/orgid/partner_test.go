// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// partnerOrg is an organisation another machine follows: its log, and its
// record as it stands.
type partnerOrg struct {
	*testOrg
	gid, id string
}

func newPartnerOrg(t *testing.T) *partnerOrg {
	t.Helper()
	o := newTestOrg(t, t0)
	l := o.memberLog(t)
	id, err := OrgIDOfKey(o.rootKey.Public())
	check(t, err)
	return &partnerOrg{testOrg: o, gid: l.log.Org(), id: id}
}

func (o *partnerOrg) record(t *testing.T) orglog.Record {
	t.Helper()
	r, ok := o.ml.log.Record()
	if !ok {
		t.Fatal("the organisation's log has no record")
	}
	return r
}

func (o *partnerOrg) rootID(t *testing.T) string {
	t.Helper()
	k, err := orglog.KeyID(o.rootKey.Public())
	check(t, err)
	return k
}

// secondGenesis is the record of a second member log under o's first
// root key: what a thief of that key signs, naming recovery keys of its
// own.
func (o *partnerOrg) secondGenesis(t *testing.T) orglog.Record {
	t.Helper()
	enc := func(k any) string {
		s, err := orglog.EncodeKey(k)
		check(t, err)
		return s
	}
	first := o.ml.o.firstRoot
	body, err := orglog.Body(orglog.Genesis{Name: "acme", Root: enc(first.Public()), Recovery: []string{enc(newKey(t).Public()), enc(newKey(t).Public())}, Domains: []string{Domain(o.orgID)}})
	check(t, err)
	line, err := orglog.Sign(first, orglog.Entry{V: 1, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: t0.Format(time.RFC3339), Body: body})
	check(t, err)
	return orglog.Record{Genesis: line}
}

func partners(t *testing.T, dir string) *Partners {
	t.Helper()
	p, err := LoadPartners(dir)
	check(t, err)
	return p
}

// A machine takes a rotation's record above the position it holds and
// never one below it, in the process and after a restart: the old root's
// record, replayed, moves nothing back (PartnerRoot.tla NoRollback, Kept;
// mutants replay-accepted, epoch-memory-only).
func TestPartnerPositionNeverGoesDown(t *testing.T) {
	t.Parallel()
	o, dir := newPartnerOrg(t), t.TempDir()
	p := partners(t, dir)
	first := o.record(t)
	h, moved, err := p.Take(Pin{Genesis: o.gid}, first, t0)
	if err != nil || !moved || h.N != 0 || h.Root != o.rootID(t) {
		t.Fatalf("the first record: %+v, moved %v, %v", h, moved, err)
	}
	o.rotate(t, t0.Add(time.Second))
	second := o.record(t)
	h, moved, err = p.Take(Pin{Genesis: o.gid}, second, t0.Add(time.Minute))
	if err != nil || !moved || h.N == 0 || h.Root != o.rootID(t) {
		t.Fatalf("the rotation's record: %+v, moved %v, %v", h, moved, err)
	}
	for name, p := range map[string]*Partners{"the same process": p, "a restarted one": partners(t, dir)} {
		if _, moved, err := p.Take(Pin{Genesis: o.gid}, first, t0.Add(time.Hour)); !errors.Is(err, ErrPartnerReplay) || moved {
			t.Fatalf("%s: the record from before the rotation: moved %v, %v; want ErrPartnerReplay", name, moved, err)
		}
		if got, _ := p.Held(o.id); got.N != h.N || got.Root != h.Root {
			t.Fatalf("%s holds position %d root %s, want %d %s", name, got.N, idHead(got.Root), h.N, idHead(h.Root))
		}
		if _, moved, err := p.Take(Pin{Genesis: o.gid}, second, t0.Add(time.Hour)); err != nil || moved {
			t.Fatalf("%s: the record held, shown again: moved %v, %v", name, moved, err)
		}
		if err := p.CheckRoot(o.id, o.root); err != nil {
			t.Fatalf("%s: the new root's certificate: %v", name, err)
		}
	}
}

// Two rotations while the machine was away: it takes the second's record
// alone, never having seen the first (PartnerRoot.tla Converges, mutant
// chain-step-only).
func TestPartnerTakesTheNewestRotationAlone(t *testing.T) {
	t.Parallel()
	o := newPartnerOrg(t)
	p := partners(t, t.TempDir())
	_, _, err := p.Take(Pin{Genesis: o.gid}, o.record(t), t0)
	check(t, err)
	o.rotate(t, t0.Add(time.Second))
	o.rotate(t, t0.Add(2*time.Second))
	h, moved, err := p.Take(Pin{Genesis: o.gid}, o.record(t), t0)
	if err != nil || !moved || h.Root != o.rootID(t) {
		t.Fatalf("the second rotation's record alone: %+v, moved %v, %v", h, moved, err)
	}
}

// The record is in the file before it is taken: a failed write takes
// nothing, and a crash after the write is read back by the restart
// (PartnerRoot.tla Kept; mutants apply-before-write, write-error-ignored
// of the kept revokes, here for the root).
func TestPartnerWrittenBeforeTaken(t *testing.T) {
	t.Parallel()
	o, dir := newPartnerOrg(t), t.TempDir()
	p := partners(t, dir)
	_, _, err := p.Take(Pin{Genesis: o.gid}, o.record(t), t0)
	check(t, err)
	old := o.rootID(t)
	o.rotate(t, t0.Add(time.Second))
	full := errors.New("no space left on device")
	p.write = func(string, []byte) error { return full }
	if _, moved, err := p.Take(Pin{Genesis: o.gid}, o.record(t), t0); !errors.Is(err, full) || moved {
		t.Fatalf("the write failed: moved %v, %v; want the write's error", moved, err)
	}
	if h, _ := p.Held(o.id); h.Root != old {
		t.Fatal("a record whose write failed was taken")
	}
	takenFirst := false
	p.write = func(path string, lines []byte) error {
		takenFirst = p.held[o.id].Root != old
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		check(t, err)
		_, err = f.Write(lines)
		check(t, err)
		check(t, f.Close())
		panic("crash")
	}
	func() {
		defer func() { _ = recover() }()
		_, _, _ = p.Take(Pin{Genesis: o.gid}, o.record(t), t0)
	}()
	if takenFirst {
		t.Fatal("the record was taken before the file held it: a crash between them loses it")
	}
	if h, _ := partners(t, dir).Held(o.id); h.Root != o.rootID(t) {
		t.Fatal("the restart after the crash does not hold the rotation the file kept")
	}
	// A torn last line is passed over: what was whole before it stands.
	path := filepath.Join(dir, PartnersFile)
	b, err := os.ReadFile(path)
	check(t, err)
	check(t, os.WriteFile(path, append(b, []byte(`{"id":"`+o.id+`","org":"`+o.gid+`","n":99,"ro`)...), 0o600))
	if h, _ := partners(t, dir).Held(o.id); h.Root != o.rootID(t) || h.N == 99 {
		t.Fatalf("after a torn line: position %d", h.N)
	}
}

// A machine that follows an organisation by its id alone takes the first
// genesis shown, under the key the id names; shown a second, in either
// order, it refuses the organisation, also after a restart, until a
// person pins one by hand (PartnerRoot.tla ConflictRefuses, mutant
// conflict-ignored; WitnessHand).
func TestPartnerTwoGenesisRefusedUntilPinnedByHand(t *testing.T) {
	t.Parallel()
	o := newPartnerOrg(t)
	owners := o.record(t)
	thiefs := o.secondGenesis(t)
	for name, order := range map[string][2]orglog.Record{"the owner's first": {owners, thiefs}, "the thief's first": {thiefs, owners}} {
		dir := t.TempDir()
		p := partners(t, dir)
		if _, _, err := p.Take(Pin{ID: o.id}, order[0], t0); err != nil {
			t.Fatalf("%s: first use: %v", name, err)
		}
		if err := p.Refused(o.id); err != nil {
			t.Fatalf("%s: refused after one genesis: %v", name, err)
		}
		if _, _, err := p.Take(Pin{ID: o.id}, order[1], t0); !errors.Is(err, ErrTwoGenesis) {
			t.Fatalf("%s: the second genesis: %v, want ErrTwoGenesis", name, err)
		}
		for who, p := range map[string]*Partners{"the process": p, "a restart": partners(t, dir)} {
			if err := p.Refused(o.id); !errors.Is(err, ErrTwoGenesis) {
				t.Fatalf("%s, %s: the organisation is not refused: %v", name, who, err)
			}
			if _, _, err := p.Take(Pin{ID: o.id}, order[0], t0); !errors.Is(err, ErrTwoGenesis) {
				t.Fatalf("%s, %s: the first genesis again lifted the refusal: %v", name, who, err)
			}
		}
		h, _, err := p.Take(Pin{Genesis: o.gid, Hand: true}, owners, t0)
		if err != nil || h.Org != o.gid || !h.Pinned {
			t.Fatalf("%s: the pin by hand: %+v, %v", name, h, err)
		}
		for who, p := range map[string]*Partners{"the process": p, "a restart": partners(t, dir)} {
			if err := p.Refused(o.id); err != nil {
				t.Fatalf("%s, %s: refused after the pin by hand: %v", name, who, err)
			}
			if h, _ := p.Held(o.id); h.Org != o.gid {
				t.Fatalf("%s, %s: follows %s, want the pinned genesis", name, who, idHead(h.Org))
			}
		}
	}
}

// A machine given the genesis id out of band is not moved, and not made
// to refuse, by a second genesis the first root's thief signs
// (PartnerRoot.tla PinnedNeverBroken, mutant pinned-breaks;
// partnerroot.pv mutant gid-unpinned).
func TestPartnerPinnedIgnoresASecondGenesis(t *testing.T) {
	t.Parallel()
	o := newPartnerOrg(t)
	p := partners(t, t.TempDir())
	_, _, err := p.Take(Pin{Genesis: o.gid}, o.record(t), t0)
	check(t, err)
	thiefs := o.secondGenesis(t)
	if _, moved, err := p.Take(Pin{Genesis: o.gid}, thiefs, t0); err == nil || moved {
		t.Fatalf("the thief's genesis under the grant's pin: moved %v, %v", moved, err)
	}
	if _, moved, err := p.Take(Pin{ID: o.id}, thiefs, t0); err == nil || moved {
		t.Fatalf("the thief's genesis by the id: moved %v, %v", moved, err)
	}
	if err := p.Refused(o.id); err != nil {
		t.Fatalf("a pinned machine refuses the organisation after the thief's genesis: %v", err)
	}
	if h, _ := p.Held(o.id); h.Org != o.gid || h.Second != "" {
		t.Fatalf("a pinned machine holds %+v", h)
	}
}

// The last confirmation is the newest statement's time, kept across a
// restart to within confirmEvery; another root's statement confirms
// nothing.
func TestPartnerConfirmationIsKept(t *testing.T) {
	t.Parallel()
	o, dir := newPartnerOrg(t), t.TempDir()
	p := partners(t, dir)
	_, _, err := p.Take(Pin{Genesis: o.gid}, o.record(t), t0)
	check(t, err)
	p.Confirm(o.id, "another root", t0.Add(48*time.Hour))
	p.Confirm(o.id, o.rootID(t), t0.Add(time.Minute))
	if h, _ := p.Held(o.id); !h.At.Equal(t0.Add(time.Minute)) {
		t.Fatalf("confirmed at %s", h.At)
	}
	p.Confirm(o.id, o.rootID(t), t0.Add(7*time.Hour))
	p.Confirm(o.id, o.rootID(t), t0.Add(8*time.Hour))
	if h, _ := partners(t, dir).Held(o.id); !h.At.Equal(t0.Add(7*time.Hour)) || h.Record == nil {
		t.Fatalf("a restart reads the confirmation of %s, record %v", h.At, h.Record != nil)
	}
	b, err := os.ReadFile(filepath.Join(dir, PartnersFile))
	check(t, err)
	if n := bytes.Count(b, []byte("\n")); n != 2 {
		t.Fatalf("%d lines kept for one record and four confirmations, want 2", n)
	}
}

// A machine takes only the organisation it was given: under a grant's
// pin, no other member log's record; by the id, no record whose genesis
// another organisation's root signed (partnerroot.pv gid-unpinned,
// genesis-unsigned).
func TestPartnerTakesOnlyTheOrganisationItWasGiven(t *testing.T) {
	t.Parallel()
	o, other := newPartnerOrg(t), newPartnerOrg(t)
	p := partners(t, t.TempDir())
	if _, moved, err := p.Take(Pin{Genesis: o.gid}, other.record(t), t0); err == nil || moved {
		t.Fatalf("another member log's record under the pin: moved %v, %v", moved, err)
	}
	if _, moved, err := p.Take(Pin{ID: o.id}, other.record(t), t0); err == nil || moved {
		t.Fatalf("another organisation's record by the id: moved %v, %v", moved, err)
	}
	if all := p.All(); len(all) != 0 {
		t.Fatalf("held after two refused records: %+v", all)
	}
}
