// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// TestChain: an entry on a wrong prev or n, after a gap, or in other bytes
// (the same JSON re-encoded) is refused.
func TestChain(t *testing.T) {
	add := func(t *testing.T) MachineAdd {
		return MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"}
	}
	t.Run("wrong prev", func(t *testing.T) {
		f := newOrg(t)
		_, n := f.log.Head()
		line := f.on(f.log.org, n, kRoot, OpMachineAdd, add(t))
		if err := f.log.Append(line, t0); !errors.Is(err, ErrStale) {
			t.Fatalf("append: %v", err)
		}
		f.log.Merge(line)
		if admits(f, kAna2) {
			t.Fatal("an entry on a wrong prev admits")
		}
	})
	t.Run("wrong n", func(t *testing.T) {
		f := newOrg(t)
		h, n := f.log.Head()
		line := f.on(h, n+1, kRoot, OpMachineAdd, add(t))
		if err := f.log.Append(line, t0); !errors.Is(err, ErrStale) {
			t.Fatalf("append: %v", err)
		}
		f.log.Merge(line)
		if admits(f, kAna2) {
			t.Fatal("an entry at a wrong n admits")
		}
	})
	t.Run("gap", func(t *testing.T) {
		f := newOrg(t)
		g := newOrg(t)
		mid := g.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
		last := g.must(kRoot, OpMachineAdd, add(t))
		f.log.Merge(last)
		if admits(f, kAna2) {
			t.Fatal("an entry after a gap admits")
		}
		f.log.Merge(mid) // the gap filled: now it does
		if !admits(f, kAna2) {
			t.Fatal("the filled chain does not admit")
		}
	})
	t.Run("re-encoded", func(t *testing.T) {
		f := newOrg(t)
		line := f.sign(kRoot, OpMachineAdd, add(t))
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatal(err)
		}
		sorted, _ := json.Marshal(m) // the same JSON, keys sorted
		var spaced bytes.Buffer
		json.Indent(&spaced, line, "", " ")
		escaped := bytes.Replace(line, []byte(`"ana-2"`), []byte("\"ana\\u002d2\""), 1)
		if bytes.Equal(escaped, line) {
			t.Fatal("setup: no escape")
		}
		h, n := f.log.Head()
		reordered := bytes.Replace(line, fmt.Appendf(nil, `"org":%q,"n":%d`, f.log.org, n+1), fmt.Appendf(nil, `"n":%d,"org":%q`, n+1, f.log.org), 1)
		if bytes.Equal(reordered, line) || h == "" {
			t.Fatal("setup: not reordered")
		}
		for name, b := range map[string][]byte{"sorted": sorted, "spaced": spaced.Bytes(), "escaped": escaped, "reordered": reordered} {
			if _, err := Parse(b); !errors.Is(err, ErrEntry) {
				t.Errorf("%s: %v, want ErrEntry", name, err)
			}
			if err := f.log.Append(b, t0); err == nil {
				t.Errorf("%s: taken", name)
			}
		}
		if err := f.log.Append(line, t0); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("bad signature", func(t *testing.T) {
		f := newOrg(t)
		line := f.sign(kRoot, OpMachineAdd, add(t))
		other := f.sign(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "ana-2", Person: "ana@example.com"})
		e, _ := Parse(line)
		o, _ := Parse(other)
		forged := bytes.Replace(line, []byte(e.Sig), []byte(o.Sig), 1)
		if err := f.log.Append(forged, t0); err == nil {
			t.Fatal("an entry under another entry's signature was taken")
		}
	})
}

// TestRevokedForkRefused: a stolen admin key's entry on a fork behind its
// undelegation is refused once the undelegation is seen, on any branch;
// its entries in the undelegation's own prefix stay (MemberLog.tla
// RevokedDelegateRefused, mutants undelegate-ignored and
// revoke-not-retroactive).
func TestRevokedForkRefused(t *testing.T) {
	f := newOrg(t)
	before := f.must(kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
	h, n := f.log.Head()
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	f.refused(kAdmin, OpPersonAdd, PersonAdd{Email: "cy@example.com"}) // on the head too
	fork := f.on(h, n, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "evil-1", Person: "ana@example.com", Groups: []string{"ops"}})
	f.log.Merge(fork)
	if f.log.Valid(id(t, fork)) || admits(f, kNew) {
		t.Fatal("the revoked admin's fork is taken")
	}
	if !f.log.Valid(id(t, before)) || !admits(f, kAna2) {
		t.Fatal("the admin's entry before its undelegation is refused")
	}
	// The same fork at a verifier that saw it first: refused once the
	// undelegation arrives.
	g := New(f.log.org)
	lines := f.log.Lines()
	g.Merge(slices.DeleteFunc(slices.Clone(lines), func(l []byte) bool { e, _ := Parse(l); return e.Op == OpUndelegate })...)
	if _, ok := g.State().Admits(kid(t, kNew)); !ok {
		t.Fatal("setup: the fork does not admit before the undelegation")
	}
	g.Merge(lines...)
	if _, ok := g.State().Admits(kid(t, kNew)); ok {
		t.Fatal("the fork admits after the undelegation arrived")
	}
}

// TestOldRootForkRefused: the old root's entry on a fork behind the
// rotate is refused (MemberLog.tla RevokedRootRefused).
func TestOldRootForkRefused(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kRec2, OpRotate, Rotate{Root: enc(t, kRoot2)})
	fork := f.on(h, n, kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "evil-1", Person: "ana@example.com"})
	f.log.Merge(fork)
	if f.log.Valid(id(t, fork)) || admits(f, kNew) {
		t.Fatal("the old root's fork behind the rotate is taken")
	}
}

// TestForkChoice: on one prev the entry the sequencer's channel handed
// first stays; one that comes later is refused, whoever signed it and
// whatever its id (the root's too), and so is a peer's; additions only
// from the chosen chain; a checkpoint names the other branch (MemberLog.tla
// ChainOf, AdoptedKept; mutant lowest-id-choice).
func TestForkChoice(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	byAdmin := f.on(h, n, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "new-1", Person: "ana@example.com"})
	byRoot := f.on(h, n, kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
	f.log.Merge(byAdmin, byRoot)
	if hd, _ := f.log.Head(); hd != id(t, byAdmin) || !admits(f, kNew) || admits(f, kAna2) {
		t.Fatal("the entry that arrived first does not stay, or the later one admits")
	}
	if fk := f.log.Forks(); len(fk) != 1 || fk[0].Refused != id(t, byRoot) || fk[0].Adopted != id(t, byAdmin) || fk[0].N != n+1 || fk[0].By != kid(t, kRoot) {
		t.Fatalf("forks %+v, want the root's entry refused at %d", fk, n+1)
	}
	for _, order := range [][2]string{{"a@example.com", "b@example.com"}, {"b@example.com", "a@example.com"}} {
		g := newOrg(t)
		first := g.on(h, n, kAdmin, OpPersonAdd, PersonAdd{Email: order[0]})
		late := g.on(h, n, kAdmin, OpPersonAdd, PersonAdd{Email: order[1]})
		g.log.Merge(first)
		g.log.Merge(late)
		if hd, _ := g.log.Head(); hd != id(t, first) {
			t.Fatalf("of two siblings (ids %s first, %s later) the first does not stay", short(id(t, first)), short(id(t, late)))
		}
	}
	// The root's checkpoint of the other branch names the chain.
	c, err := ParseCheckpoint(cpLine(t, kRoot, Checkpoint{V: 2, Org: f.log.org, Head: id(t, byRoot), N: n + 1, Issuers: "0", At: at, Life: 3600}))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.log.Anchor(c); err != nil {
		t.Fatal(err)
	}
	if hd, _ := f.log.Head(); hd != id(t, byRoot) || admits(f, kNew) || !admits(f, kAna2) {
		t.Fatal("the chain is not the one the checkpoint names")
	}
}

// TestConverge: verifiers the sequencer's channel handed the same entries
// in the same order hold the same state and head, the sequencer's,
// whatever session peers handed them besides (forks, revocations), before,
// between or after, in any order (MemberLog.tla NoForkAdopted).
func TestConverge(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
	f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	extra := [][]byte{
		f.on(h, n, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "evil-1", Person: "bob@example.com"}),
		f.on(h, n, kAna, OpMachineRemove, MachineRemove{Key: kid(t, kBob)}), // denied: another person's
		f.on(h, n, kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"}),
		f.on(h, n, kBob, OpMachineRemove, MachineRemove{Key: kid(t, kBob)}),
	}
	sequenced := f.log.Lines()
	want, wantN := f.log.Head()
	ref := New(f.log.org)
	ref.Merge(sequenced...)
	ref.Hold(extra...)
	wantState := ref.State()
	if _, ok := wantState.Admits(kid(t, kBob)); ok {
		t.Fatal("bob's own removal of bob-1, held from a peer, does not deny")
	}
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 50 {
		type step struct {
			line []byte
			peer bool
		}
		var steps []step
		for _, l := range sequenced {
			steps = append(steps, step{l, false})
		}
		for _, l := range extra {
			steps = append(steps, step{l, true})
		}
		for _, l := range sequenced { // a peer hands the sequencer's entries too, any time
			steps = append(steps, step{l, true})
		}
		r.Shuffle(len(steps), func(a, b int) { steps[a], steps[b] = steps[b], steps[a] })
		// the sequencer's channel keeps its order
		seq := 0
		v := New(f.log.org)
		for _, s := range steps { // one at a time, as a verifier receives them
			if s.peer {
				v.Hold(s.line)
			} else {
				v.Merge(sequenced[seq])
				seq++
			}
			v.Head()
		}
		// A peer's line that came before its signer's entry was not kept
		// (ErrSigner): a later session hands it again.
		v.Hold(extra...)
		if hd, hn := v.Head(); hd != want || hn != wantN {
			t.Fatalf("order %d: head %d %s, want %d %s", i, hn, short(hd), wantN, short(want))
		}
		if got := v.State(); !sameState(got, wantState) {
			t.Fatalf("order %d: another state", i)
		}
	}
}

func sameState(a, b *State) bool {
	ja, _ := json.Marshal([]any{a.Root, a.Persons, a.Machines, a.Admins, a.Removed, a.Undelegated, a.RemovedPersons})
	jb, _ := json.Marshal([]any{b.Root, b.Persons, b.Machines, b.Admins, b.Removed, b.Undelegated, b.RemovedPersons})
	return bytes.Equal(ja, jb)
}

// TestRemovalFromAnyBranch: a valid removal on a losing branch still
// denies (MemberLog.tla W_RemovedOffChain, mutant rm-in-copy-only); a
// removed key or person never comes back.
func TestRemovalFromAnyBranch(t *testing.T) {
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"}) // the sequencer's: the chain
	loser := f.on(h, n, kAdmin, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})
	f.log.Merge(loser)
	if hd, _ := f.log.Head(); hd == id(t, loser) {
		t.Fatal("setup: the removal won")
	}
	if admits(f, kAna) {
		t.Fatal("a removal off the chosen chain does not deny")
	}
	f.refused(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAna), Machine: "ana-9", Person: "ana@example.com"})
}

// TestMemberShutsOutNoLaterMachine: bob knows the key of a machine the root
// adds. On the head before it he adds that key as his own machine's, with a
// code, and removes it there: three valid entries. The root's machine stays
// (MemberLog.tla AddedStays, mutant old-branch-shuts-out), however they
// arrive and when the log is read again.
func TestMemberShutsOutNoLaterMachine(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	h, n := f.log.Head()
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "ana-9", Person: "ana@example.com"})
	code := f.on(h, n, kBob, OpCode, Code{Key: enc(t, kCode), Person: "bob@example.com", Names: []string{"z"}, Expires: exp})
	add := f.on(id(t, code), n+1, kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "z"})
	rm := f.on(id(t, add), n+2, kBob, OpMachineRemove, MachineRemove{Key: kid(t, kNew)})
	if err := f.log.Hold(code, add, rm); err != nil {
		t.Fatal(err)
	}
	if !f.log.Valid(id(t, rm)) {
		t.Fatal("bob's removal is not valid on its branch: nothing is tested")
	}
	if !admits(f, kNew) || f.log.State().Removed[kid(t, kNew)] {
		t.Error("a member's old branch shuts out a machine the root added after it")
	}
	if again := (&fx{t: t, log: f.reread()}); !admits(again, kNew) {
		t.Error("read again from its file, the log shuts the machine out")
	}
	f.must(kNew, OpMachineRemove, MachineRemove{Key: kid(t, kNew)}) // its own word still counts
	if admits(f, kNew) {
		t.Error("the machine left and is admitted")
	}
}

// TestRemovalCountsForAnAdditionSignedAgain: a signer whose head moved signs
// its addition again, so two entries add one machine. A holder that was
// handed the first one's branch still refuses the machine once it holds the
// removal made against the second: the root's always (MemberLog.tla
// SeenRemovalDenies, mutant one-addition-only), a member's because the same
// code added both.
func TestRemovalCountsForAnAdditionSignedAgain(t *testing.T) {
	t.Parallel()
	additionSignedAgain(t, kRoot, true)
	// The root's counts whoever added the machine.
	f := newOrg(t)
	h, n := f.log.Head()
	stale := f.on(h, n, kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "z", Person: "bob@example.com"})
	behind := f.log.copyLog()
	if err := behind.Merge(stale); err != nil {
		t.Fatal(err)
	}
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "z", Person: "bob@example.com"})
	f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kNew)})
	if err := behind.Hold(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	if admits(&fx{t: t, log: behind}, kNew) {
		t.Error("the root removed the machine, and an admin's addition of it on an old head admits it")
	}
}

// TestMemberRemovalCountsForAnAdditionSignedAgain: the same for a member's
// removal, of a machine a code or the root added twice.
func TestMemberRemovalCountsForAnAdditionSignedAgain(t *testing.T) {
	t.Parallel()
	additionSignedAgain(t, kBob, true)
	additionSignedAgain(t, kBob, false)
}

// additionSignedAgain: by's removal of a machine counts for a chain that holds
// an earlier addition of it by the same signer, on another head.
func additionSignedAgain(t *testing.T, by crypto.Signer, byCode bool) {
	t.Helper()
	f := newOrg(t)
	signer, op, body := kRoot, OpMachineAdd, any(MachineAdd{Key: enc(t, kNew), Machine: "z", Person: "bob@example.com"})
	if byCode {
		f.must(kRoot, OpCode, Code{Key: enc(t, kCode), Person: "bob@example.com", Names: []string{"z"}, Expires: exp})
		signer, op, body = kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "z"}
	}
	h, n := f.log.Head()
	first := f.on(h, n, signer, op, body)
	behind := f.log.copyLog()
	if err := behind.Merge(first); err != nil {
		t.Fatal(err)
	}
	b := &fx{t: t, log: behind}
	if !admits(b, kNew) {
		t.Fatal("setup: the first addition is not the chain's")
	}
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"}) // the head moves
	f.must(signer, op, body)
	f.must(by, OpMachineRemove, MachineRemove{Key: kid(t, kNew)})
	if err := behind.Hold(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	if admits(b, kNew) {
		t.Errorf("the removal is held, and the machine it removed admitted by the first addition (by a code: %v)", byCode)
	}
}

// TestPersonRemovalFromAnyBranch: the same for a person: a removal off the
// chosen chain ends their machines; a removed person never comes back.
func TestPersonRemovalFromAnyBranch(t *testing.T) {
	g := newOrg(t)
	h, n := g.log.Head()
	g.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
	g.log.Merge(g.on(h, n, kAdmin, OpPersonRemove, PersonRemove{Email: "bob@example.com"}))
	if admits(g, kBob) {
		t.Fatal("a person removal off the chosen chain does not deny")
	}
	g.must(kRoot, OpPersonRemove, PersonRemove{Email: "ana@example.com"})
	g.refused(kRoot, OpPersonAdd, PersonAdd{Email: "ana@example.com"})
	g.refused(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
}

// TestUnknownOrgRefused: an entry of another organisation is refused at
// Merge.
func TestUnknownOrgRefused(t *testing.T) {
	f := newOrg(t)
	g := New(ZeroID[:63] + "1")
	if err := g.Merge(f.log.Lines()...); !errors.Is(err, ErrOrg) {
		t.Fatalf("merge: %v", err)
	}
}

// Who removed a machine that was its own, or that came by a code of its own,
// keeps it out also where the machine comes back by another code of that
// maker, on a head before the removal: a machine removed by its owner has the
// codes it was handed still (MemberLog.tla SeenRemovalDenies,
// MemberLogOwn.cfg).
func TestOwnRemovalCountsForEveryCodeOfTheRemover(t *testing.T) {
	t.Parallel()
	for _, by := range []string{"the codes' maker", "the machine itself", "the root"} {
		f, second := newOrg(t), key(31)
		f.must(kBob, OpCode, Code{Key: enc(t, kCode), Person: "bob@example.com", Names: []string{"z"}, Expires: exp})
		f.must(kBob, OpCode, Code{Key: enc(t, second), Person: "bob@example.com", Names: []string{"y"}, Expires: exp})
		behind := f.fork()
		behind.must(second, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "y"})
		f.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "z"})
		f.must(map[string]crypto.Signer{"the codes' maker": kBob, "the machine itself": kNew, "the root": kRoot}[by], OpMachineRemove, MachineRemove{Key: kid(t, kNew)})
		if err := behind.log.Hold(f.log.Lines()...); err != nil {
			t.Fatal(err)
		}
		if by == "the codes' maker" { // also once the maker removed itself
			behind.must(kBob, OpMachineRemove, MachineRemove{Key: kid(t, kBob)})
		}
		if admits(behind, kNew) {
			t.Errorf("%s removed the machine; one behind, which holds the whole log, admits it by another code", by)
		}
	}
	// The root added the machine; the member removed it; it held a code.
	f := newOrg(t)
	f.must(kBob, OpCode, Code{Key: enc(t, kCode), Person: "bob@example.com", Names: []string{"y"}, May: Powers(), Expires: exp})
	behind := f.fork()
	behind.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "y"})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kNew), Machine: "z", Person: "bob@example.com"})
	f.must(kBob, OpMachineRemove, MachineRemove{Key: kid(t, kNew)})
	if err := behind.log.Hold(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	if admits(behind, kNew) {
		t.Error("a machine its person removed comes back by that person's own code")
	}
}

// A code for several machines whose machines may remove others stays with a
// machine that was removed: on an old head it enrols a fresh key by it, and
// that removes one the same code enrolled since. It counts for nothing. A
// removal by a machine of the chain does, whichever redeem added the key there.
func TestSharedCodeShutsNobodyOut(t *testing.T) {
	t.Parallel()
	for _, gone := range []crypto.Signer{kRoot, kAna} {
		f := newOrg(t)
		a, x, later := key(40), key(41), key(42)
		f.must(kRoot, OpCode, Code{Key: enc(t, kCode), Person: "ana@example.com", Names: []string{"*"}, May: []string{MayManageOwn}, Uses: 5, Expires: exp})
		f.must(kCode, OpRedeem, Redeem{Key: enc(t, a), Machine: "a"})
		h, n := f.log.Head()
		f.must(gone, OpMachineRemove, MachineRemove{Key: kid(t, a)})
		redeem := f.must(kCode, OpRedeem, Redeem{Key: enc(t, later), Machine: "v"})
		byX := f.on(h, n, kCode, OpRedeem, Redeem{Key: enc(t, x), Machine: "x"})
		again := f.on(id(t, byX), n+1, kCode, OpRedeem, Redeem{Key: enc(t, later), Machine: "v"})
		alone := f.on(h, n, kCode, OpRedeem, Redeem{Key: enc(t, later), Machine: "v"})
		if err := f.log.Hold(byX, again, f.on(id(t, again), n+2, x, OpMachineRemove, MachineRemove{Key: kid(t, later)}),
			alone, f.on(id(t, alone), n+1, a, OpMachineRemove, MachineRemove{Key: kid(t, later)})); err != nil {
			t.Fatal(err)
		}
		if !admits(f, later) {
			t.Error("a removed machine shuts out one that its code enrolled later")
		}
		// One of the chain removed it on another head: off the chain, it counts.
		b := f.fork()
		if err := b.log.Hold(f.on(id(t, alone), n+1, kAna, OpMachineRemove, MachineRemove{Key: kid(t, later)})); err != nil {
			t.Fatal(err)
		}
		if admits(b, later) {
			t.Error("a removal by a machine of the chain counts for one redeem of the code and not for the other")
		}
		// Made against the very entry, by one the chain does not hold yet.
		b = f.fork()
		_, m := b.log.Head()
		joins := b.on(id(t, redeem), m, kCode, OpRedeem, Redeem{Key: enc(t, key(43)), Machine: "y"})
		if err := b.log.Hold(joins, b.on(id(t, joins), m+1, key(43), OpMachineRemove, MachineRemove{Key: kid(t, later)})); err != nil {
			t.Fatal(err)
		}
		if admits(b, later) {
			t.Error("a removal that follows the chain reached it by a session, and counts for nothing")
		}
	}
	// A machine of the chain that may not remove there, by a code of one use.
	for _, m := range []MachineAdd{{Person: "ana@example.com"}, {Person: "bob@example.com", May: []string{MayManageOwn}}} {
		f := newOrg(t)
		x, later := key(41), key(42)
		f.must(kRoot, OpCode, Code{Key: enc(t, kCode), Person: "ana@example.com", Names: []string{"*"}, Expires: exp})
		h, n := f.log.Head()
		m.Key, m.Machine = enc(t, x), "x"
		f.must(kRoot, OpMachineAdd, m)
		f.must(kCode, OpRedeem, Redeem{Key: enc(t, later), Machine: "v"})
		m.Person, m.May = "ana@example.com", []string{MayManageOwn}
		old := f.on(h, n, kRoot, OpMachineAdd, m)
		alone := f.on(id(t, old), n+1, kCode, OpRedeem, Redeem{Key: enc(t, later), Machine: "v"})
		if err := f.log.Hold(old, alone, f.on(id(t, alone), n+2, x, OpMachineRemove, MachineRemove{Key: kid(t, later)})); err != nil {
			t.Fatal(err)
		}
		if !admits(f, later) {
			t.Errorf("a machine that may not remove it on the chain shuts it out: %+v", m)
		}
	}
}
