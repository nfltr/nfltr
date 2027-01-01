// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// When an invite's join and a code's redeem end (spec/rootheld/
// OneShotUse.tla): the rule every holder replays, so each case is asked of
// the sequencer (Append) and of a holder a taken-over sequencer hands the
// line (Merge).

import (
	"crypto"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// dated is sign with the entry dated d.
func (f *fx) dated(d time.Time, s crypto.Signer, op string, body any) []byte {
	f.t.Helper()
	b, err := Body(body)
	if err != nil {
		f.t.Fatal(err)
	}
	h, n := f.log.Head()
	line, err := Sign(s, Entry{V: 1, Org: f.log.org, N: n + 1, Prev: h, Op: op, At: d.UTC().Format(time.RFC3339), Body: b})
	if err != nil {
		f.t.Fatal(err)
	}
	return line
}

// at appends op dated d by a sequencer whose clock reads d.
func (f *fx) at(d time.Time, s crypto.Signer, op string, body any) []byte {
	f.t.Helper()
	line := f.dated(d, s, op, body)
	if err := f.log.Append(line, d); err != nil {
		f.t.Fatalf("%s: %v", op, err)
	}
	return line
}

// takes reports whether the log's rule takes line, on a copy: the
// sequencer's at now, and a holder's.
func (f *fx) takes(line []byte, now time.Time) (sequencer, holder error) {
	f.t.Helper()
	s, h := f.log.copyLog(), f.log.copyLog()
	sequencer = s.Append(line, now)
	if err := h.Merge(line); err != nil {
		f.t.Fatal(err)
	}
	if head, _ := h.Head(); head != id(f.t, line) {
		e, _ := Parse(line)
		holder = f.log.why(e)
	}
	return sequencer, holder
}

// refusedBy: neither the sequencer nor a holder takes line, and both say why.
func (f *fx) refusedBy(why string, line []byte, now time.Time) {
	f.t.Helper()
	s, h := f.takes(line, now)
	for who, err := range map[string]error{"the sequencer": s, "a holder": h} {
		var ce *CodeError
		if !errors.Is(err, ErrAuthority) || !errors.As(err, &ce) || ce.Why != why {
			f.t.Errorf("%s: %v, want refused as %s", who, err, why)
		}
	}
}

// oneShots are the two kinds of one-shot key, each made by the root or by
// the admin key and used by kNew.
var oneShots = []struct {
	name string
	key  crypto.Signer
	make func(f *fx, by crypto.Signer, expires string) []byte
	use  func(f *fx, d time.Time) []byte
}{
	{"invite", kInv, func(f *fx, by crypto.Signer, expires string) []byte {
		return f.must(by, OpInvite, Invite{Key: enc(f.t, kInv), Email: "cy@example.com", Expires: expires, Groups: []string{"ops"}})
	}, func(f *fx, d time.Time) []byte {
		return f.dated(d, kInv, OpJoin, Join{Key: enc(f.t, kNew), Machine: "cy-1"})
	}},
	{"code", kCode, func(f *fx, by crypto.Signer, expires string) []byte {
		return f.must(by, OpCode, Code{Key: enc(f.t, kCode), Person: "ad@example.com", Names: []string{"cy-1"}, Groups: []string{"ops"}, Expires: expires})
	}, func(f *fx, d time.Time) []byte {
		return f.dated(d, kCode, OpRedeem, Redeem{Key: enc(f.t, kNew), Machine: "cy-1"})
	}},
}

// TestOneShotCancelled: a code-cancel entry ends an invite as it ends a
// code, on a losing branch too (OneShotUse.tla NoUseAfterCancel).
func TestOneShotCancelled(t *testing.T) {
	t.Parallel()
	for _, k := range oneShots {
		f := newOrg(t)
		made := k.make(f, kAdmin, exp)
		h, n := f.log.Head()
		f.must(kRoot, OpCodeCancel, CodeCancel{Code: id(t, made)})
		f.refusedBy(CodeCancelled, k.use(f, t0), t0)

		f = newOrg(t)
		made = k.make(f, kAdmin, exp)
		cancel := f.on(h, n, kRoot, OpCodeCancel, CodeCancel{Code: id(t, made)})
		f.must(kRoot, OpPersonAdd, PersonAdd{Email: "dee@example.com"})
		if err := f.log.Hold(cancel); err != nil {
			t.Fatal(err)
		}
		if err := f.log.Append(k.use(f, t0), t0); !errors.Is(err, ErrAuthority) {
			t.Errorf("%s: used after its cancel on another branch: %v", k.name, err)
		}
	}
}

// TestInviteCancelSigners: the root and an admin cancel an invite; a
// member's machine does not.
func TestInviteCancelSigners(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		by crypto.Signer
		ok bool
	}{{kRoot, true}, {kAdmin, true}, {kAna, false}} {
		f := newOrg(t)
		made := oneShots[0].make(f, kRoot, exp)
		if err := f.log.Append(f.sign(c.by, OpCodeCancel, CodeCancel{Code: id(t, made)}), t0); (err == nil) != c.ok {
			t.Errorf("cancel by %s: %v, want taken %v", short(kid(t, c.by)), err, c.ok)
		}
	}
}

// TestOneShotMakerGone: no use after the key's maker was undelegated,
// removed or rotated out (OneShotUse.tla NoUseAfterMaker).
func TestOneShotMakerGone(t *testing.T) {
	t.Parallel()
	for _, k := range oneShots {
		for name, c := range map[string]struct {
			by  crypto.Signer
			end func(f *fx)
		}{
			"undelegated": {kAdmin, func(f *fx) { f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)}) }},
			"removed":     {kAdmin, func(f *fx) { f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kAdmin)}) }},
			"rotated out": {kRoot, func(f *fx) { f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)}) }},
		} {
			f := newOrg(t)
			k.make(f, c.by, exp)
			c.end(f)
			t.Logf("%s, its maker %s", k.name, name)
			f.refusedBy(CodeMakerGone, k.use(f, t0), t0)
		}
	}
}

// TestOneShotDated: a use dated past its key's expiry, or behind an entry
// dated past it, is taken by no holder, whatever the sequencer did
// (OneShotUse.tla NoUseAfterDate). Up to MaxEntryAhead past it is allowed
// for the signers' clocks.
func TestOneShotDated(t *testing.T) {
	t.Parallel()
	end := t0.Add(7 * 24 * time.Hour) // exp
	for _, k := range oneShots {
		f := newOrg(t)
		k.make(f, kAdmin, exp)
		if s, h := f.takes(k.use(f, end.Add(MaxEntryAhead-time.Second)), end.Add(-time.Second)); s != nil || h != nil {
			t.Errorf("%s: used in time by a clock ahead: %v, %v", k.name, s, h)
		}
		if _, h := f.takes(k.use(f, end.Add(MaxEntryAhead)), end); h == nil {
			t.Errorf("%s: a holder takes a use dated past the expiry", k.name)
		}
		f.at(end.Add(MaxEntryAhead-time.Second), kRoot, OpPersonAdd, PersonAdd{Email: "dee@example.com"})
		if _, h := f.takes(k.use(f, t0), t0); h != nil {
			t.Errorf("%s: refused behind an entry dated within the allowance: %v", k.name, h)
		}
		f.at(end.Add(MaxEntryAhead), kRoot, OpPersonAdd, PersonAdd{Email: "eve@example.com"})
		f.at(end.Add(MaxEntryAhead), kRoot, OpPersonAdd, PersonAdd{Email: "fay@example.com"})
		if err := f.log.Merge(f.dated(t0, kRoot, OpPersonAdd, PersonAdd{Email: "gil@example.com"})); err != nil {
			t.Fatal(err)
		}
		f.refusedBy(CodeExpired, k.use(f, t0), t0) // backdated: the log holds a later entry
	}
}

// TestWrongDateStopsNoLaterKey: an entry dated years ahead (a clock once
// wrong, the sequencer's too) stops no invite or code made after it
// (OneShotUse.tla OpenKeyWorks).
func TestWrongDateStopsNoLaterKey(t *testing.T) {
	t.Parallel()
	for _, k := range oneShots {
		f := newOrg(t)
		f.at(t0.AddDate(9, 0, 0), kRoot, OpPersonAdd, PersonAdd{Email: "dee@example.com"})
		k.make(f, kAdmin, exp)
		if s, h := f.takes(k.use(f, t0), t0); s != nil || h != nil {
			t.Errorf("%s: %v, %v", k.name, s, h)
		}
	}
}

// TestAppendRefusesADateAhead: the sequencer takes no entry dated more
// than MaxEntryAhead after its clock, and says whose clock is off; an old
// date it takes (a request that waited for the issuer).
func TestAppendRefusesADateAhead(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	add := PersonAdd{Email: "dee@example.com"}
	err := f.log.Append(f.dated(t0.Add(MaxEntryAhead+time.Second), kRoot, OpPersonAdd, add), t0)
	if !errors.Is(err, ErrDate) || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("an entry dated ahead: %v, want ErrDate", err)
	}
	if err := f.log.Append(f.dated(t0.Add(MaxEntryAhead), kRoot, OpPersonAdd, add), t0); err != nil {
		t.Fatalf("an entry dated within the allowance: %v", err)
	}
	if err := f.log.Append(f.dated(t0.AddDate(0, 0, -5), kRoot, OpPersonAdd, PersonAdd{Email: "eve@example.com"}), t0); err != nil {
		t.Fatalf("an old entry: %v", err)
	}
}

// TestEntryDateIsStrict: an entry's date has one form.
func TestEntryDateIsStrict(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	body, err := Body(PersonAdd{Email: "dee@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	h, n := f.log.Head()
	for _, d := range []string{"", "now", "2026-11-30", "2026-11-30T09:00:00+00:00", "2026-11-30T10:00:00+01:00", "2026-11-30T09:00:00.5Z"} {
		line, err := Sign(kRoot, Entry{V: 1, Org: f.log.org, N: n + 1, Prev: h, Op: OpPersonAdd, At: d, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(line); !errors.Is(err, ErrEntry) {
			t.Errorf("at %q: %v, want ErrEntry", d, err)
		}
	}
}

// TestOpenInvites: a person's invites that still take a join, so not one
// used, cancelled or past its expiry.
func TestOpenInvites(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	made := id(t, oneShots[0].make(f, kRoot, exp))
	ends, _ := time.Parse(time.RFC3339, exp)
	for at, want := range map[time.Time][]string{t0: {made}, ends.Add(-time.Second): {made}, ends: nil} {
		if got := f.log.State().OpenInvites("cy@example.com", at); !slices.Equal(got, want) {
			t.Errorf("at %s: %v, want %v", at, got, want)
		}
	}
	if got := f.log.State().OpenInvites("dee@example.com", t0); got != nil {
		t.Errorf("another person's: %v", got)
	}
	f.must(kRoot, OpCodeCancel, CodeCancel{Code: made})
	if got := f.log.State().OpenInvites("cy@example.com", t0); got != nil {
		t.Errorf("after its cancel: %v", got)
	}
}

// TestInviteLifeIsCapped: the sequencer takes no invite that lives longer
// than MaxCodeLife, as no code.
func TestInviteLifeIsCapped(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		life time.Duration
		ok   bool
	}{{MaxCodeLife, true}, {MaxCodeLife + time.Second, false}} {
		f := newOrg(t)
		inv := Invite{Key: enc(t, kInv), Email: "cy@example.com", Expires: t0.Add(c.life).Format(time.RFC3339)}
		if err := f.log.Append(f.sign(kRoot, OpInvite, inv), t0); (err == nil) != c.ok {
			t.Errorf("a life of %s: %v, want taken %v", c.life, err, c.ok)
		}
	}
}

// TestPairDated: a pair entry dated past its act's end is taken by no
// holder.
func TestPairDated(t *testing.T) {
	t.Parallel()
	f := pairOrg(t)
	pair := pairBody(t, kPhoneA, act(f, kComp, "ana@example.com", sid1), "ana-mac")
	end := t0.Add(PairLife + MaxEntryAhead)
	if _, h := f.takes(f.dated(end.Add(-time.Second), kAna, OpPair, pair), t0); h != nil {
		t.Errorf("dated within the allowance: %v", h)
	}
	if _, h := f.takes(f.dated(end, kAna, OpPair, pair), t0); !errors.Is(h, ErrAuthority) {
		t.Errorf("dated past the act's end: %v, want ErrAuthority", h)
	}
}
