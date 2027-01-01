// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A machine that is in the log by no code (spec/codescope AddMachine): a
// machine-add's, an invite's, a paired one. It holds the powers its entry
// names, and none when the entry names none, whoever signed it.

// addBy is a machine-add of kNew as new-1 for person, naming may.
func addBy(t testing.TB, person string, may ...string) MachineAdd {
	t.Helper()
	return MachineAdd{Key: enc(t, kNew), Machine: "new-1", Person: person, Groups: []string{"ops"}, May: may}
}

// TestAddedMachineHoldsWhatItsEntryNames: machine-adds and invites, the
// root's and an admin's, that say nothing of powers give none, and those
// that name powers give exactly these (CodeScope.tla NamedOnly; mutant
// absent-is-all).
func TestAddedMachineHoldsWhatItsEntryNames(t *testing.T) {
	t.Parallel()
	for name, by := range map[string]crypto.Signer{"the root": kRoot, "an admin": kAdmin} {
		for _, may := range [][]string{nil, {MayEnrol}, {MayApprove, MayManageOwn}, Powers()} {
			f := newOrg(t)
			f.must(by, OpMachineAdd, addBy(t, "ad@example.com", may...))
			if m := machine(f, kNew); !slices.Equal(m.May, may) {
				t.Errorf("a machine-add %s signed naming %v: the machine holds %v", name, may, m.May)
			}
		}
	}
	for _, may := range [][]string{nil, {MayAdmin}, Powers()} {
		f := newOrg(t)
		f.must(kRoot, OpInvite, Invite{Key: enc(t, kInv), Email: "cy@example.com", Expires: exp, May: may})
		f.must(kInv, OpJoin, Join{Key: enc(t, kNew), Machine: "cy-1"})
		if m := machine(f, kNew); !slices.Equal(m.May, may) {
			t.Errorf("an invite naming %v: its machine holds %v", may, m.May)
		}
	}
	f := newOrg(t)
	f.must(kAdmin, OpInvite, Invite{Key: enc(t, kInv), Email: "cy@example.com", Expires: exp})
	f.must(kInv, OpJoin, Join{Key: enc(t, kNew), Machine: "cy-1"})
	if m := machine(f, kNew); len(m.May) != 0 {
		t.Errorf("an admin's invite that names no power: its machine holds %v", m.May)
	}
	// A phone's pair act names none.
	f, _ = paired(t)
	if m := machine(f, kComp); len(m.May) != 0 {
		t.Errorf("a paired machine holds %v, want none", m.May)
	}
}

// TestAddedMachineOfNoPowerSignsNothing: the machine the root added with an
// entry that names no power (one an import wrote, before entries named any)
// makes no code, of any scope, and removes no machine but itself: refused
// by the sequencer and by a reader (CodeScope.tla ActsWithinCode,
// RemovesWithinCode; mutant absent-is-all).
func TestAddedMachineOfNoPowerSignsNothing(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpCode, scope(t, key(50), nil)) // the log is one of today's: no old rule reads on
	f.must(kRoot, OpMachineAdd, addBy(t, "ana@example.com"))
	for name, op := range map[string]struct {
		op   string
		body any
	}{
		"a code of no power":    {OpCode, scope(t, kCode, nil)},
		"a code of every power": {OpCode, scope(t, kCode, func(c *Code) { c.May = Powers() })},
		"a sibling's removal":   {OpMachineRemove, MachineRemove{Key: kid(t, kAna)}},
	} {
		f.refused(kNew, op.op, op.body)
		if f.fork().read(f.sign(kNew, op.op, op.body)) {
			t.Errorf("a reader takes %s", name)
		}
	}
	if !admits(f, kAna) {
		t.Fatal("the sibling is gone")
	}
	f.must(kNew, OpMachineRemove, MachineRemove{Key: kid(t, kNew)}) // itself: always
}

// TestAddedPowersAreItsSigners: an entry names powers of Powers, each once;
// the root names them for anyone, an admin for its own person only, as a
// code does, so an admin files no machine that approves or enrols as
// another person (CodeScope.tla NoWideCode; mutant add-unchecked).
func TestAddedPowersAreItsSigners(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	invite := func(may ...string) Invite {
		return Invite{Key: enc(t, kInv), Email: "cy@example.com", Expires: exp, May: may}
	}
	for _, may := range [][]string{{"root"}, {MayAdmin, MayAdmin}, {""}} {
		f.refused(kRoot, OpMachineAdd, addBy(t, "ana@example.com", may...))
		f.refused(kRoot, OpInvite, invite(may...))
	}
	for _, p := range Powers() {
		f.refused(kAdmin, OpMachineAdd, addBy(t, "ana@example.com", p))
		f.refused(kAdmin, OpInvite, invite(p))
	}
	f.must(kAdmin, OpMachineAdd, addBy(t, "ana@example.com")) // of no power: for anyone, as before
}

// TestAddedEntryOfBeforeIsUnchanged: a machine-add and an invite that say
// nothing of powers are the bytes, and so the id and the signature, an
// nfltr of before wrote (testdata/vectors.json, unchanged, holds both); an empty or null
// list is no second form of them.
func TestAddedEntryOfBeforeIsUnchanged(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	for op, body := range map[string]any{
		OpMachineAdd: addBy(t, "ana@example.com"),
		OpInvite:     Invite{Key: enc(t, kInv), Email: "cy@example.com", Expires: exp, Groups: []string{"web"}},
	} {
		line := f.sign(kRoot, op, body)
		if bytes.Contains(line, []byte(`"may"`)) {
			t.Errorf("%s that names no power is written with one: %s", op, line)
		}
		e, err := Parse(line)
		if err != nil || !bytes.Equal(e.Line(), line) {
			t.Fatalf("%s: %v", op, err)
		}
		for _, may := range []string{`,"may":[]`, `,"may":null`} {
			b := strings.TrimSuffix(string(e.Body), "}") + may + "}"
			h, n := f.log.Head()
			other, err := Sign(kRoot, Entry{V: 1, Org: f.log.org, N: n + 1, Prev: h, Op: op, At: at, Body: []byte(b)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Parse(other); !errors.Is(err, ErrEntry) {
				t.Errorf("%s with %s: %v, want ErrEntry", op, may, err)
			}
		}
	}
}

// TestOldFormsGiveAnAddedMachineNothingToWrite: while a log holds no code
// that names names, a reader takes a code of the old form and a removal of a
// sibling that a machine the root added signed: the old rule took both, and
// the log goes on from them. The sequencer appends neither,
// the machine makes no code of today's form, and what its old code enrolled
// holds nothing.
func TestOldFormsGiveAnAddedMachineNothingToWrite(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpMachineAdd, addBy(t, "ana@example.com"))
	code := f.sign(kNew, OpCode, oldScope(t, enc(t, kCode), "ops"))
	remove := f.sign(kNew, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})
	for what, line := range map[string][]byte{
		"an old code": code, "a sibling's removal": remove,
		"a code of today's form": f.sign(kNew, OpCode, scope(t, kCode, nil)),
	} {
		if err := f.log.Append(line, t0); !errors.Is(err, ErrAuthority) {
			t.Errorf("the sequencer on %s of a machine of no power: %v, want ErrAuthority", what, err)
		}
	}
	if g := f.fork(); !g.read(remove) || admits(g, kAna) {
		t.Error("the reader refuses a removal the old rule took")
	}
	if !f.read(code) {
		t.Fatal("the reader refuses an old code the old rule took")
	}
	redeem := f.sign(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "ana-2"})
	if err := f.log.Append(redeem, t0); !errors.Is(err, ErrAuthority) {
		t.Errorf("the sequencer on a redeem of its old code: %v, want ErrAuthority", err)
	}
	if !f.read(redeem) {
		t.Fatal("the reader refuses a redeem the old rule took")
	}
	if m := machine(f, kAna2); len(m.May) != 0 {
		t.Errorf("the old code's machine holds %v, want nothing", m.May)
	}
	f.must(kRoot, OpCode, scope(t, key(50), nil)) // the first new code ends the reading
	if f.read(f.sign(kNew, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})) || !admits(f, kAna) {
		t.Error("after the first new code a machine of no power removes a sibling")
	}
}
