// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"crypto"
	"math/rand/v2"
	"testing"
)

// A removed admin shuts no other admin out: what it signs on an old head, a
// removal of the other admin's machine, is refused, so what that admin removed
// stays out, whether a checkpoint names the removal yet or not.
func TestARemovedAdminUndoesNoRemovalOfAnother(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAdmin2), Machine: "bob-2", Person: "bob@example.com"})
	f.must(kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin2), Person: "bob@example.com", Machine: "bob-2"})
	old, n := f.log.Head()
	f.must(kRoot, OpMachineRemove, gone(t, kAdmin))
	f.must(kAdmin2, OpMachineRemove, gone(t, kAna))
	b := f.fork()
	if admits(b, kAna) {
		t.Fatal("setup: the removed machine is in")
	}
	evil := f.on(old, n, kAdmin, OpMachineRemove, gone(t, kAdmin2))
	if err := b.log.Hold(evil); err != nil {
		t.Fatal(err)
	}
	if b.log.Valid(id(t, evil)) || !admits(b, kAdmin2) {
		t.Error("the removed admin's own removal counts")
	}
	if admits(b, kAna) {
		t.Error("a machine another admin removed is in again")
	}
	if err := b.log.Anchor(f.named()); err != nil {
		t.Fatal(err)
	}
	if admits(b, kAna) {
		t.Error("and still, past a checkpoint that names its removal")
	}
}

// A removal of a stolen admin key that the root was not shown, and so removed
// its signer on an older head, is refused at a holder of both. The stolen key
// adds nothing by it: a holder cannot tell this from the case above.
func TestARefusedRemovalOfAStolenAdminGivesItNothingBack(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAdmin2), Machine: "bob-2", Person: "bob@example.com"})
	f.must(kRoot, OpDelegate, Delegate{Key: enc(t, kAdmin2), Person: "bob@example.com", Machine: "bob-2"})
	old, n := f.log.Head()
	hidden := f.on(old, n, kAdmin, OpMachineRemove, gone(t, kAdmin2))
	f.must(kRoot, OpMachineRemove, gone(t, kAdmin))
	x := key(90)
	f.must(kAdmin2, OpMachineAdd, MachineAdd{Key: enc(t, x), Machine: "bob-9", Person: "bob@example.com"})
	b := f.fork()
	if !admits(b, x) {
		t.Fatal("setup: the added machine is not in")
	}
	if err := b.log.Hold(hidden); err != nil {
		t.Fatal(err)
	}
	if admits(b, x) {
		t.Error("a machine a removed admin key added is in")
	}
}

// Two holders of the same lines and the same checkpoint admit the same
// machines, whichever copy of a recovery key's replacement came first.
func TestTheCopyThatCameFirstDecidesNoMember(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	k, m := key(90), key(91)
	stale := f.sign(kRoot, OpMachineRemove, gone(t, kAdmin)) // refused by the issuer, and not signed again
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	replace := func() []byte { return f.both(kRoot, kRec2, OpRecoveryKeys, f.keysTo(k, kRec2, true)) }
	first := replace()
	one := f.fork()
	if err := one.log.Merge(first); err != nil {
		t.Fatal(err)
	}
	f.must(kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, m), Machine: "ana-9", Person: "ana@example.com"})
	f.take(replace())
	two := f.fork()
	for _, h := range []*fx{one, two} {
		if err := h.log.Merge(append(f.log.Chain(), first, stale)...); err != nil {
			t.Fatal(err)
		}
		if err := h.log.Anchor(f.named()); err != nil {
			t.Fatal(err)
		}
	}
	if a, b := admits(one, m), admits(two, m); a != b {
		t.Errorf("the machine is in at the holder of the first copy: %v, at the other: %v", a, b)
	}
}

// The same over orders drawn at random, of more entries beside the two copies:
// after the owner's checkpoint every order gives one answer for every machine,
// also once the holder starts again, and none is in that the holder of one copy
// alone, or of the other, keeps out (CopyOrder.tla OneAnswer, NoMoreThanBefore).
func TestNoOrderOfTheCopiesDecidesAMember(t *testing.T) {
	t.Parallel()
	for name, change := range keysTwice() {
		f, between, after, moved := newOrg(t), key(91), key(92), key(93)
		stale := f.sign(kRoot, OpMachineRemove, gone(t, kAdmin))
		f.must(kRoot, OpMachineAdd, anasMachine(t, moved, "moved"))
		copies := [][]byte{change(f)}
		f.must(kAdmin, OpMachineAdd, anasMachine(t, between, "between"))
		f.must(kAdmin, OpMachineRemove, gone(t, kBob))
		copies = append(copies, change(f))
		f.moves(kRoot, "cy@example.com")
		f.take(change(f))
		f.must(kRoot, OpMachineAdd, anasMachine(t, after, "after"))
		cp := f.named()
		lines := append(append(f.log.Chain()[1:], stale), copies...)
		in := func(lines [][]byte) (got [4]bool) {
			h := &fx{t: t, log: New(f.log.Org())}
			if err := h.log.Merge(append([][]byte{f.log.Chain()[0]}, lines...)...); err != nil {
				t.Fatal(err)
			}
			if err := h.log.Anchor(cp); err != nil {
				t.Fatal(err)
			}
			again := &fx{t: t, log: h.reread()}
			if err := again.log.Anchor(cp); err != nil {
				t.Fatal(err)
			}
			for i, k := range []crypto.Signer{between, kBob, moved, after} {
				if got[i] = admits(h, k); got[i] != admits(again, k) {
					t.Errorf("%s: machine %d is in: %v, and not so after a restart", name, i, got[i])
				}
			}
			return got
		}
		want := [4]bool{false, false, true, true}
		r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- orders of a test
		for range 60 {
			r.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
			if got := in(lines); got != want {
				t.Fatalf("%s: the machines added between, removed between, added before and after are in: %v, want %v", name, got, want)
			}
		}
	}
}
