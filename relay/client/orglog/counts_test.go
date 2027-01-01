// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Log.counts: no removal that the sequencer's log holds is void at a holder that
// is kept behind, handed a branch of the removed machine's own, or handed first
// what an honest signer signed twice. Whoever adds a reason why a member's
// removal does not count has to get past these.
package orglog

import (
	"crypto"
	"testing"
)

const countsAna = "ana@example.com"

// holdValid holds lines and requires each to be valid: an attack that is none
// must not pass for one that is stopped.
func (f *fx) holdValid(ls ...[]byte) {
	f.t.Helper()
	if err := f.log.Hold(ls...); err != nil {
		f.t.Fatal(err)
	}
	for _, l := range ls {
		if !f.log.Valid(id(f.t, l)) {
			f.t.Fatalf("setup: not valid: %s", l)
		}
	}
}

func anasMachine(t testing.TB, k crypto.Signer, name string, may ...string) MachineAdd {
	return MachineAdd{Key: enc(t, k), Machine: name, Person: countsAna, May: may}
}

func anasCode(t testing.TB, k crypto.Signer, may ...string) Code {
	return Code{Key: enc(t, k), Person: countsAna, Names: []string{"*"}, May: may, Uses: 5, Expires: exp}
}

func gone(t testing.TB, k crypto.Signer) MachineRemove { return MachineRemove{Key: kid(t, k)} }

// denied: f holds a valid removal of k, and must refuse k.
func (f *fx) denied(k crypto.Signer, what string) {
	f.t.Helper()
	if admits(f, k) {
		f.t.Errorf("%s: the holder has the valid removal and admits the removed machine", what)
	}
}

// Nobody signs anything false: a machine that came by a used invite, by an
// admin's hand or by a code of one that came by a code removes a lost one. A
// holder the relay keeps behind has the whole log by a session.
func TestRemovalCountsAtAHolderBehind(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"by the laptop's code", "by its own invite, still open"} {
		f := newOrg(t)
		lap, desk, lost := key(41), key(42), key(43)
		di := "di@example.com"
		if how == "by the laptop's code" {
			f.must(kRoot, OpInvite, Invite{Key: enc(t, kInv), Email: di, May: Powers(), Expires: exp})
			f.must(kInv, OpJoin, Join{Key: enc(t, lap), Machine: "lap"})
			f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, lost), Machine: "lost", Person: di})
		} else {
			di = countsAna
			f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
			f.must(kRoot, OpInvite, Invite{Key: enc(t, kInv), Email: di, May: Powers(), Expires: exp})
		}
		b := f.fork()
		if how == "by the laptop's code" {
			f.must(lap, OpCode, Code{Key: enc(t, kCode), Person: di, Names: []string{"*"}, May: []string{MayManageOwn}, Expires: exp})
			f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
		} else {
			f.must(kInv, OpJoin, Join{Key: enc(t, desk), Machine: "desk"})
		}
		f.must(desk, OpMachineRemove, gone(t, lost))
		b.holdValid(f.log.Lines()...)
		b.denied(lost, how)
	}
	// The admin came by an invite, as every invited admin did.
	{
		f := newOrg(t)
		ad, desk, lost := key(41), key(42), key(43)
		f.must(kRoot, OpInvite, Invite{Key: enc(t, kInv), Email: "di@example.com", May: Powers(), Expires: exp})
		f.must(kInv, OpJoin, Join{Key: enc(t, ad), Machine: "di-1"})
		f.must(kRoot, OpDelegate, Delegate{Key: enc(t, ad), Person: "di@example.com", Machine: "di-1"})
		f.must(ad, OpMachineAdd, MachineAdd{Key: enc(t, lost), Machine: "lost", Person: "di@example.com"})
		b := f.fork()
		f.must(ad, OpMachineAdd, MachineAdd{Key: enc(t, desk), Machine: "desk", Person: "di@example.com", May: []string{MayManageOwn}})
		f.must(desk, OpMachineRemove, gone(t, lost))
		b.holdValid(f.log.Lines()...)
		b.denied(lost, "an admin's machine-add")
	}
	// The remover came by a code of a machine whose own code was cancelled since.
	f := newOrg(t)
	lap, desk, lost := key(41), key(42), key(43)
	f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
	first := f.must(kRoot, OpCode, anasCode(t, kCode, MayManageOwn, MayEnrol))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, lap), Machine: "lap"})
	f.must(lap, OpCode, anasCode(t, key(33), MayManageOwn))
	f.must(kRoot, OpCodeCancel, CodeCancel{Code: id(t, first)})
	b := f.fork()
	f.must(key(33), OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
	f.must(desk, OpMachineRemove, gone(t, lost))
	b.holdValid(f.log.Lines()...)
	b.denied(lost, "a code of a machine whose code was cancelled")
}

// The removed machine signs on the head before its removal what could end its
// remover's word, and the relay hands a holder that branch first.
func TestRemovedMachineVoidsNoRemoval(t *testing.T) {
	t.Parallel()
	desk, lost := key(41), key(42)
	for how, run := range map[string]func(t *testing.T) *fx{
		// lost (manage-own) removes its remover first.
		"it removes its remover": func(t *testing.T) *fx {
			f := newOrg(t)
			f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost", MayManageOwn))
			c := anasCode(t, kCode, MayManageOwn)
			c.Uses = 1
			f.must(kAna, OpCode, c)
			f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
			b := f.fork()
			f.must(desk, OpMachineRemove, gone(t, lost))
			b.must(lost, OpMachineRemove, gone(t, desk))
			b.holdValid(f.log.Lines()...)
			return b
		},
		// lost (manage-own) removes the machine that made its remover's code.
		"it removes the code's maker": func(t *testing.T) *fx {
			f := newOrg(t)
			f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost", MayManageOwn))
			f.must(kAna, OpCode, anasCode(t, kCode, MayManageOwn))
			b := f.fork()
			f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
			f.must(desk, OpMachineRemove, gone(t, lost))
			b.must(lost, OpMachineRemove, gone(t, kAna))
			b.holdValid(f.log.Lines()...)
			return b
		},
		// lost made the code its remover came by: it cancels it on a head before.
		"it cancels its code": func(t *testing.T) *fx {
			f := newOrg(t)
			f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost", MayEnrol, MayManageOwn))
			cl := f.must(lost, OpCode, anasCode(t, kCode, MayManageOwn))
			b := f.fork()
			f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
			f.must(desk, OpMachineRemove, gone(t, lost))
			b.must(lost, OpCodeCancel, CodeCancel{Code: id(t, cl)})
			b.holdValid(f.log.Lines()...)
			return b
		},
		// lost has no power; it was shown the code, and spends it.
		"it spends the code": func(t *testing.T) *fx {
			f := newOrg(t)
			f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
			c := anasCode(t, kCode, MayManageOwn)
			c.Uses = 1
			f.must(kAna, OpCode, c)
			b := f.fork()
			f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
			f.must(desk, OpMachineRemove, gone(t, lost))
			b.must(kCode, OpRedeem, Redeem{Key: enc(t, key(44)), Machine: "other"})
			b.holdValid(f.log.Lines()...)
			return b
		},
	} {
		t.Run(how, func(t *testing.T) { run(t).denied(lost, how) })
	}
}

// The removed machine enrols its remover's public key by a code without a
// power, on the head before the remover joined.
func TestRemoverEnrolledWithoutThePowerStillRemoves(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"a code it was shown", "a code it makes"} {
		f := newOrg(t)
		desk, lost := key(41), key(42)
		may := []string{MayEnrol}
		if how == "a code it was shown" {
			may = nil
			f.must(kRoot, OpCode, anasCode(t, kCode))
		}
		f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost", may...))
		b := f.fork()
		f.must(kRoot, OpMachineAdd, anasMachine(t, desk, "desk", MayManageOwn))
		f.must(desk, OpMachineRemove, gone(t, lost))
		if may != nil {
			b.must(lost, OpCode, anasCode(t, kCode))
		}
		b.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
		b.holdValid(f.log.Lines()...)
		b.denied(lost, how)
	}
}

// The end of a code signed twice, since the head had moved, and the remover's
// use of it between the two: everybody but the relay is honest.
func TestCodeEndedTwiceVoidsNoRemoval(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"root cancels", "maker cancels", "admin removes the maker"} {
		f := newOrg(t)
		desk, lost, maker := key(41), key(42), key(43)
		f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
		f.must(kRoot, OpMachineAdd, anasMachine(t, maker, "maker", Powers()...))
		cl := f.must(maker, OpCode, anasCode(t, kCode, MayManageOwn))
		s, op, body := kRoot, OpCodeCancel, any(CodeCancel{Code: id(t, cl)})
		switch how {
		case "maker cancels":
			s = maker
		case "admin removes the maker":
			s, op, body = kAdmin, OpMachineRemove, gone(t, maker)
		}
		b := f.fork()
		first := f.sign(s, op, body)
		f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
		f.must(desk, OpMachineRemove, gone(t, lost))
		f.must(s, op, body)
		if err := b.log.Merge(first); err != nil {
			t.Fatal(err)
		}
		b.holdValid(f.log.Lines()...)
		b.denied(lost, how)
	}
}

// Two machines are stolen, and one made the code of the machine that removes
// both: its cancel on an old head brings the other back no more than itself.
func TestMakersCancelVoidsNoRemoval(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	desk, lost, maker := key(41), key(42), key(43)
	f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
	f.must(kRoot, OpMachineAdd, anasMachine(t, maker, "maker", Powers()...))
	cl := f.must(maker, OpCode, anasCode(t, kCode, MayManageOwn))
	b := f.fork()
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
	f.must(desk, OpMachineRemove, gone(t, maker))
	f.must(desk, OpMachineRemove, gone(t, lost))
	b.must(maker, OpCodeCancel, CodeCancel{Code: id(t, cl)})
	b.holdValid(f.log.Lines()...)
	b.denied(maker, "the maker")
	b.denied(lost, "the other")
}

// lostAndMaker is a log with a lost machine without powers and a maker of codes
// with all of them.
func lostAndMaker(t *testing.T) (f *fx, desk, lost, maker crypto.Signer) {
	f, desk, lost, maker = newOrg(t), key(41), key(42), key(43)
	f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost"))
	f.must(kRoot, OpMachineAdd, anasMachine(t, maker, "maker", Powers()...))
	return
}

// behindBy merges the stale copy first, then holds the whole honest log; the
// removal rm itself must be valid there.
func (f *fx) behindBy(b *fx, stale, rm []byte) {
	f.t.Helper()
	if err := b.log.Merge(stale); err != nil {
		f.t.Fatal(err)
	}
	if h, _ := b.log.Head(); h != id(f.t, stale) {
		f.t.Fatal("setup: the stale copy is not the chain's")
	}
	if err := b.log.Hold(f.log.Lines()...); err != nil {
		f.t.Fatal(err)
	}
	if !b.log.Valid(id(f.t, rm)) {
		f.t.Fatal("setup: the removal is not valid")
	}
}

// The rotation was signed twice, as the head had moved: it ends the codes of
// the replaced root.
func TestRotationSignedTwiceVoidsNoRemoval(t *testing.T) {
	t.Parallel()
	f, desk, lost, _ := lostAndMaker(t)
	f.must(kRoot, OpCode, anasCode(t, kCode, MayManageOwn))
	b := f.fork()
	stale := f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
	rm := f.must(desk, OpMachineRemove, gone(t, lost))
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"}) // the old root saw it too
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)))
	f.must(kRoot2, OpPersonAdd, PersonAdd{Email: "dy@example.com"})
	f.behindBy(b, stale, rm)
	b.denied(lost, "rotate signed again")
}

// The maker of the code is put out twice, and signed an entry between.
func TestMakerPutOutTwiceVoidsNoRemoval(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"member removed by the root", "admin undelegated"} {
		f, desk, lost, maker := lostAndMaker(t)
		var op string
		var body any = gone(t, maker)
		op = OpMachineRemove
		if how == "admin undelegated" {
			f.must(kRoot, OpDelegate, Delegate{Key: enc(t, maker), Person: countsAna, Machine: "maker"})
			op, body = OpUndelegate, Undelegate{Key: kid(t, maker)}
		}
		f.must(maker, OpCode, anasCode(t, kCode, MayManageOwn))
		b := f.fork()
		stale := f.sign(kRoot, op, body)
		f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
		rm := f.must(desk, OpMachineRemove, gone(t, lost))
		f.must(maker, OpCode, anasCode(t, key(33)))
		f.must(kRoot, op, body)
		f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
		f.behindBy(b, stale, rm)
		b.denied(lost, how)
	}
}

// The remover's addition was signed for an old head without a power first.
func TestStaleAdditionOfTheRemoverVoidsNoRemoval(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"root signs again with the power", "it comes by a code instead"} {
		f, desk, lost, _ := lostAndMaker(t)
		f.must(kRoot, OpCode, anasCode(t, kCode, MayManageOwn))
		b := f.fork()
		stale := f.sign(kAdmin, OpMachineAdd, anasMachine(t, desk, "desk")) // an admin gives another's machine none
		f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
		if how == "it comes by a code instead" {
			f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
		} else {
			f.must(kRoot, OpMachineAdd, anasMachine(t, desk, "desk", MayManageOwn))
		}
		rm := f.must(desk, OpMachineRemove, gone(t, lost))
		f.must(kRoot, OpPersonAdd, PersonAdd{Email: "dy@example.com"})
		f.behindBy(b, stale, rm)
		b.denied(lost, how)
	}
}

// The remover came by a code of the root that was replaced since, and the lost
// machine removes it on the head before its own removal.
func TestRemoverByAReplacedRootsCodeStillRemoves(t *testing.T) {
	t.Parallel()
	f, desk, lost := newOrg(t), key(41), key(42)
	f.must(kRoot, OpMachineAdd, anasMachine(t, lost, "lost", MayManageOwn))
	f.must(kRoot, OpCode, anasCode(t, kCode, MayManageOwn))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, desk), Machine: "desk"})
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)))
	b := f.fork()
	stale := f.sign(lost, OpMachineRemove, gone(t, desk))
	rm := f.must(desk, OpMachineRemove, gone(t, lost))
	f.behindBy(b, stale, rm)
	b.denied(lost, "after a rotate")
}
