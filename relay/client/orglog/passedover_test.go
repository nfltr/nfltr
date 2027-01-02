// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"crypto"
	"errors"
	"math/rand/v2"
	"testing"
)

// twice is an organisation whose root removes a machine on a head that has
// moved, and so again on the new one: stale is the first copy, which the issuer
// refused and anybody who carries it can hand on. Between the two the machine
// (maker) signed what does fills in, on f; b is a holder with the log from
// before all of it, more a further machine of the same person.
func twice(t *testing.T, does func(f *fx, maker crypto.Signer), more ...crypto.Signer) (f, b *fx, stale []byte) {
	t.Helper()
	f = newOrg(t)
	maker := key(43)
	f.must(kRoot, OpMachineAdd, anasMachine(t, maker, "maker", Powers()...))
	f.must(kRoot, OpDelegate, Delegate{Key: enc(t, maker), Person: countsAna, Machine: "maker"})
	for _, k := range more {
		f.must(kRoot, OpMachineAdd, anasMachine(t, k, "more-1"))
	}
	b = f.fork()
	stale = f.sign(kRoot, OpMachineRemove, gone(t, maker))
	does(f, maker)
	f.must(kRoot, OpMachineRemove, gone(t, maker))
	return f, b, stale
}

// named is the root's checkpoint of f's head.
func (f *fx) named() *Checkpoint {
	f.t.Helper()
	return f.checkpointBy(kRoot, f.log.Lines()[len(f.log.Lines())-1])
}

// A removal counts also where an entry before it is refused, whoever signed it
// and however the holder came by the lines (MemberLog.tla RemovalHolds, mutant
// refused-stops: every entry after a refused one was refused, the root's too).
func TestARemovalAfterARefusedEntryCounts(t *testing.T) {
	t.Parallel()
	for _, by := range []crypto.Signer{kAna, kAdmin, kRoot} {
		var rm []byte
		f, b, stale := twice(t, func(f *fx, maker crypto.Signer) {
			f.must(maker, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
			f.must(maker, OpCode, anasCode(t, key(33)))
			rm = f.must(by, OpMachineRemove, gone(t, kAna2))
		}, kAna2)
		who := "removal by " + short(kid(t, by))
		if err := b.log.Merge(stale); err != nil {
			t.Fatal(err)
		}
		if !admits(b, kAna2) {
			t.Fatal("setup: the machine is not in before its removal")
		}
		lines := f.log.Lines()
		// The rest of the log, last line first: any part of it, in any order.
		for i := len(lines) - 1; i >= 0; i-- {
			_ = b.log.Hold(lines[i]) // a line whose signer is not known yet comes again below
		}
		if err := b.log.Hold(lines...); err != nil {
			t.Fatal(err)
		}
		if !b.log.Valid(id(t, rm)) {
			t.Errorf("%s: refused for the sake of an entry before it", who)
		}
		b.denied(kAna2, who)
		again := &fx{t: t, log: b.reread()}
		again.denied(kAna2, who+", read again from the file")
	}
}

// What is passed over adds nothing: no machine, person, code or admin, nor what
// came by them, on the chain a checkpoint names either.
func TestAPassedOverEntryAddsNothing(t *testing.T) {
	t.Parallel()
	mine, byCode, code, after := key(50), key(51), key(52), key(53)
	var refused [][]byte
	f, b, stale := twice(t, func(f *fx, maker crypto.Signer) {
		refused = append(refused,
			f.must(maker, OpPersonAdd, PersonAdd{Email: "cy@example.com"}),
			f.must(maker, OpMachineAdd, anasMachine(t, mine, "mine")),
			f.must(maker, OpCode, anasCode(t, code)),
			f.must(code, OpRedeem, Redeem{Key: enc(t, byCode), Machine: "by-code"}))
		f.must(kRoot, OpMachineAdd, anasMachine(t, after, "after"))
	})
	if err := b.log.Merge(append([][]byte{stale}, f.log.Lines()...)...); err != nil {
		t.Fatal(err)
	}
	for _, named := range []bool{false, true} {
		if named {
			if err := b.log.Anchor(f.named()); err != nil {
				t.Fatalf("a checkpoint past a refused entry is not taken: %v", err)
			}
			if h, _ := b.log.Head(); h != id(t, f.log.Chain()[len(f.log.Chain())-1]) {
				t.Fatal("the chain is not the one the checkpoint names")
			}
			if !admits(b, after) {
				t.Error("the root's own addition after a refused entry does not count")
			}
		}
		for _, l := range refused {
			if b.log.Valid(id(t, l)) {
				t.Errorf("named %v: a refused entry counts: %s", named, l)
			}
		}
		st := b.log.State()
		_, _, _, open := st.OneShot(kid(t, code))
		if _, person := st.Persons["cy@example.com"]; admits(b, mine) || admits(b, byCode) || person || open {
			t.Errorf("named %v: a refused entry added something", named)
		}
	}
	// A sequencer that holds the first removal takes nothing the machine signs.
	s := f.fork()
	if err := s.log.Hold(stale); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.log.Head(); h != id(t, f.log.Chain()[len(f.log.Chain())-1]) {
		t.Fatal("a peer's line cut the chain at a refused entry")
	}
	g, _, late := twice(t, func(*fx, crypto.Signer) {})
	b = &fx{t: t, log: New(g.log.org)}
	if err := b.log.Merge(g.log.Lines()[:len(g.log.Lines())-1]...); err != nil {
		t.Fatal(err)
	}
	b.must(kRoot, OpPersonAdd, PersonAdd{Email: "dy@example.com"})
	if err := b.log.Hold(late); err != nil {
		t.Fatal(err)
	}
	b.refused(key(43), OpPersonAdd, PersonAdd{Email: "ey@example.com"})
}

// What a refused entry took away stays away on the chain a checkpoint names:
// everybody without the first copy refuses it, and the checkpoint would keep
// it in for good (MemberLog.tla CheckpointBound, mutant passed-removal-lost).
func TestARefusedRemovalHoldsOnTheNamedChain(t *testing.T) {
	t.Parallel()
	f, b, stale := twice(t, func(f *fx, maker crypto.Signer) {
		f.must(maker, OpMachineRemove, gone(t, kAna2))
		f.must(maker, OpPersonRemove, PersonRemove{Email: "bob@example.com"})
	}, kAna2)
	if err := b.log.Merge(append([][]byte{stale}, f.log.Lines()...)...); err != nil {
		t.Fatal(err)
	}
	if err := b.log.Anchor(f.named()); err != nil {
		t.Fatal(err)
	}
	b.denied(kAna2, "a machine")
	b.denied(kBob, "a person's machine")
	if !admits(b, kAna) {
		t.Error("a machine nobody removed is out")
	}
}

// A checkpoint may name a refused entry as the head: its signer holds no
// revocation of it, and the next one may be days away.
func TestACheckpointMayNameARefusedEntry(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	b := f.fork()
	stale := f.sign(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	f.must(kAdmin, OpMachineRemove, gone(t, kAna))
	if err := b.log.Merge(append([][]byte{stale}, f.log.Lines()...)...); err != nil {
		t.Fatal(err)
	}
	if err := b.log.Anchor(f.named()); err != nil {
		t.Fatal(err)
	}
	b.denied(kAna, "the head it names")
}

// Two holders of the same entries, handed in whatever order and by whomever,
// have the same members, before a checkpoint and after it (MemberLog.tla
// OrderFree, mutant arrival-alone); after it, those of a holder that never saw the
// first copy, less what the machine added in between.
func TestSameEntriesSameMembersPastARefusedEntry(t *testing.T) {
	t.Parallel()
	added := key(50)
	f, b, stale := twice(t, func(f *fx, maker crypto.Signer) {
		f.must(maker, OpMachineAdd, anasMachine(t, added, "added"))
		f.must(kRoot, OpMachineAdd, anasMachine(t, key(53), "after"))
		f.must(kAna, OpMachineRemove, gone(t, kAna2))
	}, kAna2)
	lines := append([][]byte{stale}, f.log.Lines()...)
	r := rand.New(rand.NewPCG(1, 2))
	var want [2]*State
	for i := range 60 {
		g := b.fork()
		r.Shuffle(len(lines), func(a, b int) { lines[a], lines[b] = lines[b], lines[a] })
		for _, l := range lines {
			_ = g.log.Merge(l) // again below: its signer's entry may come later
		}
		if err := g.log.Merge(lines...); err != nil {
			t.Fatal(err)
		}
		for j := range want {
			st := g.log.State()
			if want[j] == nil {
				want[j] = st
			} else if !sameState(st, want[j]) {
				t.Fatalf("order %d, checkpoint %v: other members", i, j == 1)
			}
			if err := g.log.Anchor(f.named()); err != nil {
				t.Fatal(err)
			}
		}
	}
	all := f.log.State()
	for k := range all.Machines {
		_, in := all.Admits(k)
		if _, got := want[1].Admits(k); got != (in && k != kid(t, added)) {
			t.Errorf("machine %s: in %v, want %v", all.Machines[k].Machine, got, !got)
		}
	}
}

// The same for an admin whose key the root took back twice, step by step as
// the model has it (scripts/spec-rootheld.sh traces).
func TestARemovalAfterAnUndelegationSignedTwice(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	b := New(f.log.org)
	f.must(kRoot, OpMachineAdd, anasMachine(t, kAna2, "lost"))
	before := f.log.Lines()
	stale := f.sign(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	f.must(kAdmin, OpMachineAdd, anasMachine(t, key(50), "added"))
	f.must(kRoot, OpMachineRemove, gone(t, kAna2))
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	h := &fx{t: t, log: b}
	for _, step := range []func() error{
		func() error { return b.Merge(before...) },
		func() error { return b.Merge(stale) },
		func() error { return b.Hold(f.log.Lines()...) },
		func() error { h.denied(kAna2, "from a peer"); return b.Merge(f.log.Lines()...) },
		func() error { h.denied(kAna2, "from the sequencer"); return b.Anchor(f.named()) },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	h.denied(kAna2, "named by a checkpoint")
	if admits(h, key(50)) {
		t.Error("a machine the admin added after the first copy is in")
	}
	if hd, _ := b.Head(); hd != id(t, f.log.Chain()[len(f.log.Chain())-1]) {
		t.Error("the holder is not on the named chain")
	}
}

// checkpointBy is by's checkpoint that names the entry line.
func (f *fx) checkpointBy(by crypto.Signer, line []byte) *Checkpoint {
	f.t.Helper()
	e, err := Parse(line)
	if err != nil {
		f.t.Fatal(err)
	}
	c, err := ParseCheckpoint(cpLine(f.t, by, Checkpoint{V: 2, Org: f.log.org, Head: e.ID(), N: e.N, Issuers: "0", At: at, Life: 3600}))
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// A checkpoint keeps its chain while its signer may sign one: an admin's fork,
// named by that admin, gives way to the sequencer's chain once the root has
// taken the key back (MemberLogTwiceCp.cfg, mutant named-for-good).
func TestARevokedAdminsCheckpointKeepsNoChain(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	b := f.fork()
	fork := f.sign(kAdmin, OpMachineRemove, gone(t, kBob))
	if err := b.log.Hold(fork); err != nil {
		t.Fatal(err)
	}
	if err := b.log.Anchor(f.checkpointBy(kAdmin, fork)); err != nil {
		t.Fatal(err)
	}
	b.denied(kBob, "while the admin is one")
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	f.must(kRoot, OpMachineAdd, anasMachine(t, key(50), "later"))
	if err := b.log.Merge(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	if !admits(b, key(50)) || !admits(b, kBob) {
		t.Error("the fork of an admin that is none any more is still the chain")
	}
}

// A revoked key shuts nobody out: what it signed beside its revocation takes
// nothing away and is no chain, in whatever order two such entries come
// (MemberLog.tla RevokedShutsNobodyOut, mutants passed-removal-everywhere,
// arrival-alone).
func TestARevokedKeyShutsNobodyOut(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	revoked := f.sign(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	b := f.fork()
	if err := b.log.Hold(revoked); err != nil {
		t.Fatal(err)
	}
	x, y := f.sign(kAdmin, OpMachineRemove, gone(t, kBob)), f.sign(kAdmin, OpPersonRemove, PersonRemove{Email: countsAna})
	at, _ := f.log.Head()
	for _, order := range [][][]byte{{x}, {x, y}, {y, x}} {
		g := b.fork()
		if err := g.log.Hold(revoked); err != nil {
			t.Fatal(err)
		}
		if err := g.log.Merge(order...); err != nil {
			t.Fatal(err)
		}
		if !admits(g, kBob) || !admits(g, kAna) {
			t.Error("a revoked admin shut a machine out")
		}
		if h, _ := g.log.Head(); h != at {
			t.Error("the chain goes on through a refused entry that leads to no valid one")
		}
	}
}

// Nor does a removed machine's key undo another's removal: that its refused entry
// removes the machine that signed one leaves the removal as it was.
func TestARefusedRemovalUndoesNoOther(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	thief, lost := key(50), key(51)
	f.must(kRoot, OpMachineAdd, anasMachine(t, thief, "thief", MayManageOwn))
	f.must(kRoot, OpCode, anasCode(t, kCode))
	side := f.fork()
	revoked := f.sign(kRoot, OpMachineRemove, gone(t, thief))
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, lost), Machine: "lost"})
	f.must(kAna, OpMachineRemove, gone(t, lost))
	f.must(kRoot, OpMachineRemove, gone(t, thief))
	// The removed machine's own second use of the code, on the head before.
	side.must(kCode, OpRedeem, Redeem{Key: enc(t, lost), Machine: "lost"})
	x := side.sign(thief, OpMachineRemove, gone(t, kAna))
	b := &fx{t: t, log: New(f.log.org)}
	if err := errors.Join(b.log.Merge(side.log.Lines()...), b.log.Hold(revoked), b.log.Hold(f.log.Lines()...)); err != nil {
		t.Fatal(err)
	}
	b.denied(lost, "before the refused entry")
	if err := b.log.Merge(x); err != nil {
		t.Fatal(err)
	}
	b.denied(lost, "after it")
}

// Where a refused entry removed a machine or a person, the name is free for
// what the root adds after it, and what that machine then removes is gone.
func TestANameARefusedRemovalFreedIsFree(t *testing.T) {
	t.Parallel()
	for _, person := range []bool{false, true} {
		f := newOrg(t)
		lost, bob2 := key(50), key(51)
		f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
		b := f.fork()
		revoked := f.sign(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
		if person {
			f.must(kAdmin, OpPersonRemove, PersonRemove{Email: "bob@example.com"})
		} else {
			f.must(kAdmin, OpMachineRemove, gone(t, kBob))
		}
		add := f.must(kRoot, OpMachineAdd, anasMachine(t, bob2, "bob-1", MayManageOwn))
		f.must(bob2, OpMachineRemove, gone(t, lost))
		f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
		c := b.fork() // on the sequencer's chain, with the first copy from a peer
		if err := errors.Join(c.log.Hold(revoked), c.log.Merge(f.log.Lines()...)); err != nil {
			t.Fatal(err)
		}
		if !admits(c, bob2) || admits(c, kBob) {
			t.Errorf("person %v: on the sequencer's chain the name is not the root's machine's alone", person)
		}
		if err := errors.Join(b.log.Merge(revoked), b.log.Hold(f.log.Lines()...)); err != nil {
			t.Fatal(err)
		}
		if !b.log.Valid(id(t, add)) {
			t.Errorf("person %v: the root's machine is refused: the removed one still has the name", person)
		}
		b.denied(lost, "removed by the root's machine")
		if err := b.log.Anchor(f.named()); err != nil {
			t.Fatal(err)
		}
		if !admits(b, bob2) {
			t.Errorf("person %v: the root's machine is out", person)
		}
		b.denied(kBob, "the machine that had the name")
	}
}

// The root's removal of what a refused entry added counts, also where the root
// itself added the same on another branch.
func TestTheRootsRemovalOfARefusedAdditionCounts(t *testing.T) {
	t.Parallel()
	k := key(50)
	for _, person := range []bool{false, true} {
		f := newOrg(t)
		b := f.fork()
		b.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
		if person {
			f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
			f.must(kRoot, OpPersonRemove, PersonRemove{Email: "cy@example.com"})
			b.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
			b.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, k), Machine: "k", Person: "cy@example.com"})
		} else {
			f.must(kAdmin, OpMachineAdd, anasMachine(t, k, "k"))
			f.must(kRoot, OpMachineRemove, gone(t, k))
			b.must(kRoot, OpMachineAdd, anasMachine(t, k, "k"))
		}
		if err := b.log.Hold(f.log.Lines()...); err != nil {
			t.Fatal(err)
		}
		b.denied(k, "what the root removed")
	}
}

// An entry that is not valid on its own branch is refused by who holds the
// revocation as well: a sequencer that took it would hand out a chain nobody
// else follows.
func TestAnEntryNobodyElseTakesIsNotTaken(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	revoked := f.sign(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	f.must(kAdmin, OpMachineAdd, anasMachine(t, key(50), "mine"))
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"}) // the chain goes on past it
	if err := f.log.Hold(revoked); err != nil {
		t.Fatal(err)
	}
	if err := f.log.Append(f.sign(kRoot, OpMachineAdd, anasMachine(t, key(51), "mine")), t0); err == nil {
		t.Error("a machine by a name that a refused entry took is added; who lacks the revocation refuses it")
	}
}

// Whom an entry of the chain put out signs no checkpoint of it, though the
// holder passes that entry over.
func TestWhomTheChainPutOutSignsNoCheckpointOfIt(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpDelegate, Delegate{Key: enc(t, kAna), Person: countsAna, Machine: "ana-1"})
	b := f.fork()
	stale := f.sign(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	head := f.must(kAdmin, OpMachineRemove, gone(t, kAna))
	if err := errors.Join(b.log.Merge(stale), b.log.Hold(f.log.Lines()...)); err != nil {
		t.Fatal(err)
	}
	if err := b.log.Anchor(f.checkpointBy(kAna, head)); err == nil {
		t.Error("the checkpoint of an admin its own chain removed is taken")
	}
	if err := b.log.Anchor(f.checkpointBy(kRoot, head)); err != nil {
		t.Error(err)
	}
}

// Behind a refused entry the branch of a peer still shows its last valid state
// (HeldStates: who is known by a key a holder has not caught up with).
func TestARefusedEntryHidesNoHeldState(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	b, side := f.fork(), f.fork()
	side.must(kRoot, OpMachineAdd, anasMachine(t, key(50), "new"))
	x := side.sign(kAdmin, OpMachineRemove, gone(t, key(50)))
	b.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	if err := b.log.Hold(append(side.log.Lines(), x)...); err != nil {
		t.Fatal(err)
	}
	for st := range b.log.HeldStates() {
		if _, in := st.Admits(kid(t, key(50))); in {
			return
		}
	}
	t.Error("the machine the root added on a peer's branch is in no held state")
}

// adminsCode is a newOrg whose admin made a code for its own person before the
// root took its key back; revoked is that, which only a peer hands on, and before
// the log up to there.
func adminsCode(t *testing.T) (f *fx, before [][]byte, revoked []byte) {
	t.Helper()
	f = newOrg(t)
	f.must(kAdmin, OpCode, Code{Key: enc(t, kCode), Person: "ad@example.com", Names: []string{"*"}, Uses: 5, Expires: exp})
	return f, f.log.Lines(), f.sign(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
}

// The name a refused removal freed is no way to put its machine out: a machine
// that takes it by a code the revoked admin made before is not in, and the old
// one stays, until a checkpoint names the chain, for whose signer it is gone.
func TestACodeTakesNoMachinesPlace(t *testing.T) {
	t.Parallel()
	f, before, revoked := adminsCode(t)
	mine := key(60)
	f.must(kAdmin, OpMachineRemove, gone(t, kBob))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, mine), Machine: "bob-1"})
	b := &fx{t: t, log: New(f.log.org)}
	if err := errors.Join(b.log.Merge(before...), b.log.Hold(revoked), b.log.Merge(f.log.Lines()...)); err != nil {
		t.Fatal(err)
	}
	if !admits(b, kBob) || admits(b, mine) {
		t.Errorf("the machine is in: %v, the one that took its name: %v", admits(b, kBob), admits(b, mine))
	}
	if err := b.log.Anchor(f.named()); err != nil {
		t.Fatal(err)
	}
	if admits(b, kBob) || !admits(b, mine) {
		t.Errorf("on the named chain the machine is in: %v, the one that took its name: %v", admits(b, kBob), admits(b, mine))
	}
}

// Two refused entries on one place, each with a valid one after it: the chain
// ends before both, in whatever order they came, until a checkpoint tells.
func TestTwoWaysPastARefusedEntryAreNone(t *testing.T) {
	t.Parallel()
	f, before, revoked := adminsCode(t)
	later, mine := key(61), key(60)
	g := f.fork()
	f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	f.must(kRoot, OpMachineAdd, anasMachine(t, later, "later"))
	g.must(kAdmin, OpPersonAdd, PersonAdd{Email: "dy@example.com"})
	g.must(kCode, OpRedeem, Redeem{Key: enc(t, mine), Machine: "mine"})
	for _, order := range [][]*fx{{f, g}, {g, f}} {
		b := &fx{t: t, log: New(f.log.org)}
		if err := errors.Join(b.log.Merge(before...), b.log.Hold(revoked), b.log.Merge(order[0].log.Lines()...), b.log.Merge(order[1].log.Lines()...)); err != nil {
			t.Fatal(err)
		}
		if admits(b, later) || admits(b, mine) {
			t.Error("the one that came first is the chain")
		}
		if err := b.log.Anchor(f.named()); err != nil {
			t.Fatal(err)
		}
		if !admits(b, later) || admits(b, mine) {
			t.Error("the chain is not the one the checkpoint names")
		}
	}
}

// The root removes a person whose admin's machine a refused entry had removed:
// the person's other machines go too, their names are free, and the admin key
// signs no checkpoint any more, of an older head either.
func TestARemovedPersonGoesWhole(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpDelegate, Delegate{Key: enc(t, kBob), Person: "bob@example.com", Machine: "bob-1"})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, key(62)), Machine: "bob-2", Person: "bob@example.com"})
	before := f.log.Lines()
	revoked := f.sign(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	f.must(kAdmin, OpMachineRemove, gone(t, kBob))
	f.must(kRoot, OpPersonRemove, PersonRemove{Email: "bob@example.com"})
	f.must(kRoot, OpMachineAdd, anasMachine(t, key(63), "bob-2"))
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	b := &fx{t: t, log: New(f.log.org)}
	if err := errors.Join(b.log.Merge(before...), b.log.Hold(revoked), b.log.Merge(f.log.Lines()...)); err != nil {
		t.Fatal(err)
	}
	if _, admin := b.log.State().Admins[kid(t, kBob)]; admin {
		t.Error("the removed person holds an admin key")
	}
	if !admits(b, key(63)) {
		t.Error("the root's machine by a freed name is out")
	}
	if b.log.CheckCheckpoint(f.checkpointBy(kBob, before[len(before)-1])) == nil {
		t.Error("the removed person's admin key signs a checkpoint")
	}
}

// What the root takes back counts also where only a refused entry's person had
// it on that branch: an admin key and an approver key. So does a member's
// removal of its own machine, for the addition of the same signer.
func TestWhatIsTakenBackPastARefusedEntryCounts(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	b := f.fork()
	mine := key(70)
	b.must(kAdmin, OpMachineAdd, anasMachine(t, mine, "mine"))
	b.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	b.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	f.must(kAdmin, OpMachineAdd, anasMachine(t, mine, "mine"))
	for _, x := range []*fx{b, f} {
		x.must(kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin2), Person: "cy@example.com", Machine: "cy-1"})
		x.must(kRoot, OpApproverKey, ApproverKey{Key: enc(t, p256(40)), Person: "cy@example.com", RPID: "example.com", Origin: "https://example.com"})
	}
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin2)})
	f.must(kRoot, OpApproverKeyRemove, ApproverKeyRemove{Key: kid(t, p256(40))})
	f.must(kAna, OpMachineRemove, gone(t, mine))
	if err := b.log.Hold(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	st := b.log.State()
	if _, admin := st.Admins[kid(t, kAdmin2)]; admin {
		t.Error("the undelegated admin is one")
	}
	if _, in := st.ApproverKeyOf(kid(t, p256(40))); in {
		t.Error("the removed approver key is in")
	}
	b.denied(mine, "removed by its person")
}
