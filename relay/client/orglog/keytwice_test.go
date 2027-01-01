// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"crypto"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
)

// keysTwice are the replacements of a recovery key signed on a head that has
// moved, and so again: the body is made anew each time, as a second run does, so
// a certificate in it is another one.

func keysTwice() map[string]func(f *fx) []byte {
	return map[string]func(f *fx) []byte{
		"the first recovery key":  func(f *fx) []byte { return f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)) },
		"the second recovery key": func(f *fx) []byte { return f.both(kRoot, kRec1, OpRecoveryKeys, f.keysTo(kRec1, kNewB, false)) },
	}
}

// A removal after the second copy of a recovery key's replacement counts at a holder that was
// handed the first copy, whoever signed the removal, and that holder takes the
// next checkpoint (RecoveryKeys.tla RemovalHolds, mutant copy-is-void: the
// second copy was void beside the first, and all after it refused).
func TestARemovalAfterAKeyChangeSignedTwice(t *testing.T) {
	t.Parallel()
	for name, change := range keysTwice() {
		for by, remover := range map[string]crypto.Signer{"the root": kRoot, "an admin": kAdmin, "a member": kAna} {
			f, lost := newOrg(t), key(42)
			f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
			b := f.fork()
			stale := change(f)
			f.must(kAna, OpCode, anasCode(t, key(33)))
			f.take(change(f))
			f.must(remover, OpMachineRemove, gone(t, lost))
			last := f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
			if err := b.log.Merge(stale); err != nil {
				t.Fatal(err)
			}
			if err := b.log.Hold(f.log.Lines()...); err != nil {
				t.Fatal(err)
			}
			b.denied(lost, name+", removed by "+by)
			if err := b.log.Anchor(f.checkpointBy(kRoot, last)); err != nil {
				t.Errorf("%s: the next checkpoint: %v", name, err)
				continue
			}
			if h, _ := b.log.Head(); h != id(t, last) {
				t.Errorf("%s: the chain is not the one the checkpoint names", name)
			}
			b.denied(lost, name+", after the checkpoint")
			if !admits(b, kAna) {
				t.Errorf("%s: a machine nobody removed is out", name)
			}
		}
	}
}

// moves is a head for f's log: an entry of the root's that changes nothing
// asked about here.
func (f *fx) moves(root crypto.Signer, email string) []byte {
	f.t.Helper()
	return f.must(root, OpPersonAdd, PersonAdd{Email: email})
}

// Two holders of the same entries go by the same members once a checkpoint
// names the owner's log, whichever copy each was handed first and in whatever
// order the rest came, also when they start again; nobody removed is in.
func TestAKeyChangeSignedTwiceEndsOnTheNamedChain(t *testing.T) {
	t.Parallel()
	for name, change := range keysTwice() {
		f, lost, early, late := newOrg(t), key(42), key(43), key(44)
		f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
		f.must(kRoot, OpMachineAdd, anasMachine(t, early, "early"))
		b := f.fork()
		stale := change(f)
		f.must(kAna, OpCode, anasCode(t, key(33)))
		f.must(kAdmin, OpMachineRemove, gone(t, early))
		f.take(change(f))
		f.must(kRoot, OpMachineRemove, gone(t, lost))
		last := f.must(kRoot, OpMachineAdd, anasMachine(t, late, "late"))
		lines := f.log.Lines()
		tail := append([][]byte{stale}, lines[len(b.log.Lines()):]...)
		for seed := range uint64(20) {
			r := rand.New(rand.NewPCG(seed, 1))
			h := b.fork()
			r.Shuffle(len(tail), func(i, j int) { tail[i], tail[j] = tail[j], tail[i] })
			for _, l := range tail {
				if r.IntN(2) == 0 {
					_ = h.log.Hold(l) // its signer's key may come later
				} else {
					_ = h.log.Merge(l)
				}
			}
			if err := h.log.Merge(tail...); err != nil {
				t.Fatal(err)
			}
			h.denied(lost, name)
			h.denied(early, name)
			if err := h.log.Anchor(f.checkpointBy(kRoot, last)); err != nil {
				t.Fatalf("%s, order %d: %v", name, seed, err)
			}
			again := &fx{t: t, log: h.reread()}
			if err := again.log.Anchor(f.checkpointBy(kRoot, last)); err != nil {
				t.Fatalf("%s, order %d, started again: %v", name, seed, err)
			}
			for _, h := range []*fx{h, again} {
				if got, _ := h.log.Head(); got != id(t, last) || !sameState(h.log.State(), f.log.State()) {
					t.Fatalf("%s, order %d: not the owner's log and its members", name, seed)
				}
			}
		}
	}
}

// Two changes to different new keys on one place are rivals, as before: the
// first a holder took stands, and what follows the other counts for nothing.
func TestTwoDifferentChangesAreNoCopies(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	for name, two := range map[string][2][]byte{
		"two new roots": {f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)), f.both(kRec1, kRec2, OpRotate, f.rotated(kThief))},
		"one new root, other signers": {f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)),
			f.sign(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})},
		"two new recovery keys": {f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)), f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewB, kRec2, true))},
	} {
		for i := range 2 {
			b := f.fork()
			after := kRoot
			if name != "two new recovery keys" {
				after = kRoot2
				if name == "two new roots" && i == 0 {
					after = kThief
				}
			}
			on := f.on(id(t, two[1-i]), n+1, after, OpMachineRemove, gone(t, kBob))
			if err := b.log.Merge(two[i], two[1-i], on); err != nil {
				t.Fatal(err)
			}
			if got, _ := b.log.Head(); got != id(t, two[i]) || b.log.Valid(id(t, two[1-i])) || b.log.Valid(id(t, on)) || !admits(b, kBob) {
				t.Errorf("%s: the one that came second counts", name)
			}
			_ = h
		}
	}
}

// The owner was shown a log without the removal of an admin, and signed a
// replacement on it that no issuer takes. That admin adds nobody by it, whichever
// copy came first, also when the machine starts again, and where another admin's
// stolen key names that branch (mutant named-copy-stands). What it took away there
// is gone, and stays gone past the owner's next checkpoint: a holder of that copy
// alone goes by the removal, so every holder does (CopyOrder.tla OneAnswer,
// NoMoreThanBefore), until the root adds the machine again.
func TestARemovedAdminGetsNothingUnderAnotherCopy(t *testing.T) {
	t.Parallel()
	for name, change := range keysTwice() {
		f, evil, desk := newOrg(t), key(45), key(47)
		f.must(kRoot, OpMachineAdd, anasMachine(t, desk, "desk", Powers()...))
		f.must(kRoot, OpDelegate, Delegate{Key: enc(t, desk), Person: countsAna, Machine: "desk"})
		b, shown := f.fork(), f.fork()
		bad := [][]byte{shown.must(desk, OpMachineAdd, anasMachine(t, evil, "evil")), shown.must(desk, OpMachineRemove, gone(t, kBob))}
		bad = append(bad, shown.take(change(shown)))
		f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, desk)})
		stands := id(t, f.take(change(f)))
		mine := f.must(kRoot, OpMachineAdd, anasMachine(t, key(46), "mine"))
		if err := errors.Join(b.log.Merge(f.log.Lines()...), b.log.Merge(bad...)); err != nil {
			t.Fatal(err)
		}
		first := f.fork() // it takes the other copy first
		if err := errors.Join(first.log.Merge(bad...), first.log.Merge(f.log.Lines()...)); err != nil {
			t.Fatal(err)
		}
		nothing := func(when string, h *fx) {
			t.Helper()
			if admits(h, evil) || admits(h, kBob) {
				t.Errorf("%s, %s: the removed admin added a machine, or one it took away is in", name, when)
			}
		}
		nothing("handed over", b)
		nothing("the other copy first", first)
		if h, _ := b.log.Head(); h != id(t, mine) {
			t.Errorf("%s: the chain left the owner's log", name)
		}
		cp := f.checkpointBy(kAdmin, bad[len(bad)-1])
		if err := b.log.Anchor(cp); err != nil {
			t.Fatalf("setup: an admin's checkpoint: %v", err)
		}
		if l := b.log.result().stands; l[len(l)-1].id != stands {
			t.Errorf("%s: the copy that an admin names took the place of the owner's", name)
		}
		if admits(b, evil) {
			t.Errorf("%s: named by an admin, the removed one added a machine", name)
		}
		again := &fx{t: t, log: b.reread()}
		nothing("started again", again)
		if err := again.log.Anchor(cp); err != nil {
			t.Fatal(err)
		}
		if admits(again, evil) {
			t.Errorf("%s: started again and named, the removed admin added a machine", name)
		}
		if err := again.log.Anchor(f.checkpointBy(kRoot, mine)); err != nil {
			t.Fatal(err)
		}
		nothing("back on the owner's log", again)
		if h, _ := again.log.Head(); h != id(t, mine) || !admits(again, key(46)) {
			t.Errorf("%s: not back on the owner's log", name)
		}
	}
}

// A person who is an admin on the way to one copy alone is none, whichever copy
// came first.
func TestAnAdminOnTheWayToOneCopyIsNone(t *testing.T) {
	t.Parallel()
	for name, change := range keysTwice() {
		f, desk := newOrg(t), key(47)
		f.must(kRoot, OpMachineAdd, anasMachine(t, desk, "desk", Powers()...))
		shown := f.fork()
		shown.must(kRoot, OpDelegate, Delegate{Key: enc(t, desk), Person: countsAna, Machine: "desk"})
		shown.take(change(shown))
		f.moves(kRoot, "cy@example.com")
		f.take(change(f))
		for order, logs := range map[string][2]*fx{"the owner's first": {f, shown}, "the other first": {shown, f}} {
			h := &fx{t: t, log: New(f.log.Org())}
			if err := errors.Join(h.log.Merge(logs[0].log.Lines()...), h.log.Merge(logs[1].log.Lines()...)); err != nil {
				t.Fatal(err)
			}
			if _, ok := h.log.State().Admins[kid(t, desk)]; ok || !admits(h, desk) {
				t.Errorf("%s, %s: an admin: %v, in: %v; want in, and no admin", name, order, ok, admits(h, desk))
			}
		}
	}
}

// A rotation has no copies: nfltr makes a new root each time, so the same one on
// another head is somebody's with a recovery key. It stays void beside the first,
// and what the owner removed before the first stays removed (mutant root-copy).
func TestARotationSignedAgainIsNoCopy(t *testing.T) {
	t.Parallel()
	for name, rotate := range map[string]func(f *fx) []byte{
		"one recovery key":   func(f *fx) []byte { return f.sign(kRec1, OpRotate, Rotate{Root: enc(f.t, kRoot2)}) },
		"both recovery keys": func(f *fx) []byte { return f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)) },
	} {
		for next, on := range map[string]func(f *fx) []byte{
			"another root":   func(f *fx) []byte { return f.both(kRec1, kRec2, OpRotate, f.rotated(kThief)) },
			"a recovery key": func(f *fx) []byte { return f.both(kRoot2, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)) },
		} {
			f, lost := newOrg(t), key(42)
			f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
			g := f.fork()
			g.take(rotate(g))
			f.must(kRoot, OpMachineRemove, gone(t, lost))
			f.take(rotate(f))
			b := f.fork()
			head, _ := f.log.Head()
			if next == "a recovery key" && name == "one recovery key" { // rec1 made the root alone: they are one hand
				continue
			}
			g.take(on(g))
			if err := b.log.Merge(g.log.Lines()...); err != nil {
				t.Fatal(err)
			}
			b.denied(lost, name+", then "+next)
			if h, _ := b.log.Head(); h != head {
				t.Errorf("%s, then %s: the chain left the owner's log", name, next)
			}
		}
	}
}

// One stolen recovery key of an organisation made before the rule of two signs
// a rotation it made again, on an old head. It shuts out nobody the replaced root
// added after that head, and no chain goes there.
func TestARotationOnAnOldHeadShutsNobodyOut(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kRoot, OpMachineAdd, anasMachine(t, key(46), "mine"))
	f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot3)))
	head, _ := f.log.Head()
	old := f.on(h, n, kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	on := f.on(id(t, old), n+1, kRoot2, OpMachineRemove, gone(t, kBob)) // the second root was replaced too
	next := f.on(id(t, old), n+1, kRec1, OpRotate, Rotate{Root: enc(t, kThief)})
	b := &fx{t: t, log: New(f.log.org)}
	if err := b.log.Merge(slices.Concat(f.log.Lines(), [][]byte{old, on, next})...); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.log.Head(); got != head || !admits(b, key(46)) || !admits(b, kBob) || b.log.Valid(id(t, on)) || b.log.Valid(id(t, next)) {
		t.Error("a copy on an old head changed something")
	}
	for _, c := range []*Checkpoint{f.checkpointBy(kAdmin, old), f.checkpointBy(kRoot2, on)} {
		if err := b.log.CheckCheckpoint(c); err == nil {
			t.Error("a checkpoint of a chain without the last key change is taken")
		}
	}
}

// The key change after the second copy stands for a holder of the first copy:
// what it replaces signs nothing more, and what followed the first copy still
// counts (RecoveryKeys.tla StandsKept; mutant first-copy-void).
func TestTheNextKeyChangeIsOnTheSecondCopy(t *testing.T) {
	t.Parallel()
	f, lost := newOrg(t), key(42)
	f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
	b := f.fork()
	h, n := f.log.Head()
	first := func() []byte { return f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)) }
	second := func() []byte { return f.both(kRoot, kNewA, OpRecoveryKeys, f.keysTo(kNewA, kNewB, false)) }
	c1 := first()
	aside := f.on(id(t, c1), n+1, kRoot, OpMachineRemove, gone(t, kBob))
	f.moves(kRoot, "cy@example.com")
	f.take(first())
	stale := second() // and this one twice as well
	f.moves(kRoot, "dy@example.com")
	f.take(second())
	last := f.must(kRoot, OpMachineRemove, gone(t, lost))
	if err := b.log.Merge(c1, aside); err != nil {
		t.Fatal(err)
	}
	b.denied(kBob, "what followed the first copy")
	if err := b.log.Merge(f.log.Chain()[n : n+2]...); err != nil {
		t.Fatal(err)
	}
	if err := b.log.Merge(stale); err != nil {
		t.Fatal(err)
	}
	if k := b.log.Keys(); k.Recovery[0] != kid(t, kNewA) || k.Recovery[1] != kid(t, kNewB) {
		t.Fatalf("the change signed on the second copy is not in force: %+v", k)
	}
	b.denied(kBob, "what followed the first copy, after the next change")
	thief := f.bothOn(h, n, kRoot, kRec2, OpRecoveryKeys, f.keysTo(kThief, kRec2, true))
	if err := b.log.Merge(append(f.log.Lines(), thief)...); err != nil {
		t.Fatal(err)
	}
	b.denied(lost, "two changes, each signed twice")
	b.denied(kBob, "what followed the first copy, at the end")
	if err := b.log.Anchor(f.checkpointBy(kRoot, last)); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.log.Head(); got != id(t, last) || b.log.Valid(id(t, thief)) {
		t.Error("not on the owner's log")
	}
}

// Two changes signed on a branch that no issuer took, and both again on the
// owner's log: the second replaces a key that signed the first, whose copy on the
// owner's log is in force all the same, with what follows it (mutant
// first-copy-refused).
func TestTwoChangesOnAnotherBranchThenAgain(t *testing.T) {
	t.Parallel()
	f, lost := newOrg(t), key(42)
	f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
	both := func(f *fx) {
		f.take(f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
		f.take(f.both(kRoot, kNewA, OpRecoveryKeys, f.keysTo(kNewA, kNewB, false)))
	}
	b := f.fork()
	both(b)
	f.moves(kRoot, "cy@example.com")
	both(f)
	last := f.must(kRoot, OpMachineRemove, gone(t, lost))
	if err := b.log.Merge(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	b.denied(lost, "before a checkpoint")
	for i, line := range f.log.Chain() {
		if !b.log.Valid(id(t, line)) {
			t.Errorf("entry %d of the owner's log is refused", i+1)
		}
	}
	if err := b.log.Anchor(f.checkpointBy(kRoot, last)); err != nil {
		t.Fatal(err)
	}
	if h, _ := b.log.Head(); h != id(t, last) || !sameState(b.log.State(), f.log.State()) {
		t.Error("not the owner's log and its members")
	}
}

// The same new recovery key by the same signers, but after another change of that
// place, is no copy: the changes before it are part of what it says.
func TestTheSameKeyAfterAnotherChangeIsNoCopy(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	g := f.fork()
	f.take(f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
	head, _ := f.log.Head()
	g.take(g.both(kRoot, kRec2, OpRecoveryKeys, g.keysTo(kNewB, kRec2, true)))
	g.take(g.both(kRoot, kRec2, OpRecoveryKeys, g.keysTo(kNewA, kRec2, true)))
	g.take(g.both(kNewA, kRec2, OpRotate, g.rotated(kThief)))
	on := g.must(kThief, OpMachineRemove, gone(t, kBob))
	if err := f.log.Merge(g.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	if h, _ := f.log.Head(); h != head || f.log.Valid(id(t, on)) || !admits(f, kBob) {
		t.Error("what follows another change to the same key counts")
	}
}

// A checkpoint from before a key change does not keep the holder off it, where
// another entry came first on the head that the checkpoint names.
func TestAnOlderCheckpointKeepsTheStandingChange(t *testing.T) {
	t.Parallel()
	for name, change := range keysTwice() {
		f := newOrg(t)
		b := f.fork()
		old := f.log.Chain()
		if err := b.log.Anchor(f.checkpointBy(kRoot, old[len(old)-1])); err != nil {
			t.Fatal(err)
		}
		g := f.fork()
		aside := g.moves(kRoot, "cy@example.com")
		c := f.take(change(f))
		if err := b.log.Merge(aside, c); err != nil {
			t.Fatal(err)
		}
		if h, _ := b.log.Head(); h != id(t, c) {
			t.Errorf("%s: the chain leaves the change that stands out", name)
		}
	}
}

// What was signed between the two copies counts at a holder of the first copy: a
// removal at once, an addition once a checkpoint names the chain; and both still
// count when the root that signed them is replaced later on that chain (mutant
// copy-goes-nowhere).
func TestWhatWasSignedBetweenTheCopiesCounts(t *testing.T) {
	t.Parallel()
	for name, change := range keysTwice() {
		f, lost, between := newOrg(t), key(42), key(46)
		f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
		b := f.fork()
		stale := change(f)
		f.must(kRoot, OpMachineRemove, gone(t, lost))
		f.must(kRoot, OpMachineAdd, anasMachine(t, between, "between"))
		copied := f.take(change(f))
		if err := b.log.Merge(append([][]byte{stale}, f.log.Lines()...)...); err != nil {
			t.Fatal(err)
		}
		b.denied(lost, name+", before a checkpoint")
		if err := b.log.Anchor(f.checkpointBy(kRoot, copied)); err != nil {
			t.Fatal(err)
		}
		b.denied(lost, name+", on the chain a checkpoint names")
		if !admits(b, between) {
			t.Errorf("%s: a machine added between the copies is out", name)
		}
		rec, other := crypto.Signer(kNewA), crypto.Signer(kRec2)
		if name == "the second recovery key" {
			rec, other = kRec1, kNewB
		}
		if err := b.log.Merge(f.take(f.both(rec, other, OpRotate, f.rotated(kRoot2)))); err != nil {
			t.Fatal(err)
		}
		b.denied(lost, name+", after the root's replacement")
		if !admits(b, between) {
			t.Errorf("%s: after the root's replacement a machine added between the copies is out", name)
		}
	}
}

// Another organisation follows the keys by their record: one that holds the
// first copy's goes on to the next change after the second, and takes the
// second as the same keys, whichever it holds.
func TestRecordOfAKeyChangeSignedTwice(t *testing.T) {
	t.Parallel()
	for name, change := range keysTwice() {
		f := newOrg(t)
		ghost := f.fork()
		ghost.take(change(ghost))
		f.moves(kRoot, "cy@example.com")
		f.take(change(f))
		first, _ := ghost.log.Record()
		second, _ := f.log.Record()
		rec := kRec1
		if name == "the first recovery key" {
			rec = kNewA
		}
		other := kRec2
		if name == "the second recovery key" {
			other = kNewB
		}
		f.take(f.both(rec, other, OpRotate, f.rotated(kRoot3)))
		next, _ := f.log.Record()
		for what, p := range map[string]struct {
			held, next Record
			over       int
		}{"first, second": {first, second, 0}, "second, first": {second, first, 0}, "first, next": {first, next, 1}, "next, first": {next, first, -1}} {
			if over, err := Goes(p.held, p.next); err != nil || over != p.over {
				t.Errorf("%s: %s: %d %v, want %d", name, what, over, err, p.over)
			}
		}
	}
}

// The same new recovery key by other keys, after another change, is another
// change: two records part there.
func TestRecordOfTheSameKeyByOtherKeysParts(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	g := f.fork()
	g.take(g.both(kRoot, kRec2, OpRecoveryKeys, g.keysTo(kNewA, kRec2, true)))
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)))
	f.take(f.both(kRoot2, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
	held, _ := g.log.Record()
	next, _ := f.log.Record()
	if _, err := Goes(held, next); !errors.Is(err, ErrKeyFork) {
		t.Errorf("another change to the same key is taken for the one held: %v", err)
	}
}

// The next change on the second copy that only a peer handed revokes the key it
// replaces, as one on the first does: what that key signs beside it counts for
// nothing.
func TestAPeersNextChangeOnTheSecondCopyRevokes(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	b := f.fork()
	change := keysTwice()["the first recovery key"]
	stale := change(f)
	f.moves(kRoot, "cy@example.com")
	f.take(change(f))
	beside := f.sign(kRoot, OpMachineRemove, gone(t, kBob))
	f.take(f.both(kNewA, kRec2, OpRotate, f.rotated(kRoot2)))
	if err := errors.Join(b.log.Merge(stale), b.log.Hold(f.log.Lines()...), b.log.Hold(beside)); err != nil {
		t.Fatal(err)
	}
	if b.log.Valid(id(t, beside)) || !admits(b, kBob) {
		t.Error("what the replaced root signed beside the next change counts")
	}
}

// Two replaced keys sign a change they once signed again on an old head: what the
// replaced root signs after it counts for nothing, no chain goes there, also at a
// holder that was handed it first, and no checkpoint names it.
func TestACopyByReplacedKeysGivesNothing(t *testing.T) {
	t.Parallel()
	for name, org := range map[string]func(testing.TB) *fx{"two keys from the start": jointOrg, "made before the rule of two": newOrg} {
		f := org(t)
		h, n := f.log.Head()
		f.moves(kRoot, "cy@example.com")
		f.take(f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true)))
		f.take(f.both(kRoot, kNewA, OpRecoveryKeys, f.keysTo(kNewA, kNewB, false)))
		f.take(f.both(kNewA, kNewB, OpRotate, f.rotated(kRoot2)))
		head, _ := f.log.Head()
		c := f.bothOn(h, n, kRoot, kRec2, OpRecoveryKeys, f.keysTo(kNewA, kRec2, true))
		bad := [][]byte{
			f.on(id(t, c), n+1, kRoot, OpPersonAdd, PersonAdd{Email: "evil@example.com"}),
			f.on(id(t, c), n+1, kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)}),
			f.on(id(t, c), n+1, kRoot, OpMachineRemove, gone(t, kAdmin)),
		}
		after, before := f.fork(), &fx{t: t, log: New(f.log.org)}
		if err := errors.Join(before.log.Merge(f.log.Lines()[:n]...), before.log.Merge(append([][]byte{c}, bad...)...), before.log.Merge(f.log.Lines()...),
			after.log.Merge(append([][]byte{c}, bad...)...)); err != nil {
			t.Fatal(err)
		}
		for when, b := range map[string]*fx{"handed over after the owner's log": after, "handed over first": before} {
			for _, l := range bad {
				if b.log.Valid(id(t, l)) {
					t.Errorf("%s, %s: what the replaced root signed counts", name, when)
				}
			}
			if got, _ := b.log.Head(); got != head || !admits(b, kAdmin) {
				t.Errorf("%s, %s: not on the owner's log", name, when)
			}
			for _, by := range []crypto.Signer{kRoot, kAdmin, kRec2} {
				if b.log.Anchor(f.checkpointBy(by, c)) == nil {
					t.Errorf("%s, %s: a checkpoint of the copy is taken", name, when)
				}
			}
		}
	}
}
