// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"slices"
	"testing"
	"time"
)

// A second use of a one-shot key, signed beside its first on the same
// parent, is valid on its own branch; when its id is the lower one the fork
// choice takes it, and the chain a holder computes ends there: every entry
// the organisation logged after the first use is off the chain. One merged
// line, signed by a key nobody can remove.

// forkOrg is newOrg, the root's approvers of db (ana and bob), the admin's
// invite of mal, mal's join (its machine mal-1), and then what the
// organisation did after it: the root narrows db's approvers to ana, moves
// bob-1 out of db, the admin adds carol and her machine, and the root
// removes mal-1. It returns the invite's and the join's lines.
func forkOrg(t *testing.T) (f *fx, invite, join []byte, kCarol crypto.Signer) {
	t.Helper()
	f = newOrg(t)
	f.must(kRoot, OpApprovers, Approvers{Service: "db", Place: "group:db", Persons: []string{"ana@example.com", "bob@example.com"}})
	invite = f.must(kAdmin, OpInvite, Invite{Key: enc(t, kInv), Email: "mal@example.com", Expires: exp, Groups: []string{"web"}})
	join = f.must(kInv, OpJoin, Join{Key: enc(t, kNew), Machine: "mal-1"})
	f.must(kRoot, OpApprovers, Approvers{Service: "db", Place: "group:db", Persons: []string{"ana@example.com"}})
	f.must(kRoot, OpMachineMove, MachineMove{Key: kid(t, kBob), Groups: []string{}})
	kCarol = key(14)
	f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "carol@example.com"})
	f.must(kAdmin, OpMachineAdd, MachineAdd{Key: enc(t, kCarol), Machine: "carol-1", Person: "carol@example.com", Groups: []string{"web"}})
	f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kNew)})
	return f, invite, join, kCarol
}

// secondUse is a join the invite's key signs again on the invite's entry,
// for key k, with an id below the first join's (its at varies until it is:
// one try in two).
func secondUse(t *testing.T, f *fx, invite, join []byte, k crypto.Signer) []byte {
	t.Helper()
	inv, err := Parse(invite)
	if err != nil {
		t.Fatal(err)
	}
	first := id(t, join)
	body, err := Body(Join{Key: enc(t, k), Machine: "mal-2"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4096 {
		line, err := Sign(kInv, Entry{V: 1, Org: f.log.org, N: inv.N + 1, Prev: inv.ID(), Op: OpJoin,
			At: t0.Add(time.Duration(i) * time.Second).Format(time.RFC3339), Body: body})
		if err != nil {
			t.Fatal(err)
		}
		if id(t, line) < first {
			return line
		}
	}
	t.Fatal("no lower id in 4096 tries")
	return nil
}

// A holder that merges the second use (Merge: a peer's head exchange, the
// relay's mailbox) loses the entries after the first.
func TestSecondUseOfAnInviteDropsTheLogAfterIt(t *testing.T) {
	t.Parallel()
	f, invite, join, kCarol := forkOrg(t)
	before := f.log.State()
	if !admits(f, kCarol) || admits(f, kNew) || slices.Contains(before.ApproversOf("db", "group:db"), "bob@example.com") {
		t.Fatal("setup: carol-1 admitted, mal-1 removed, bob no approver of db")
	}
	headBefore, nBefore := f.log.Head()
	cp, err := SignCheckpoint(kAdmin, NewCheckpoint(f.log, nil, Numbers{}, t0))
	if err != nil {
		t.Fatal(err)
	}

	kEvil := key(15)
	if err := f.log.Merge(secondUse(t, f, invite, join, kEvil)); err != nil {
		t.Fatal(err)
	}

	st := f.log.State()
	head, n := f.log.Head()
	if head != headBefore {
		t.Errorf("one merged line moved the head from entry %d to entry %d: the %d entries after the invite's first use are off the chain", nBefore, n, nBefore-n)
	}
	if !admits(f, kCarol) {
		t.Error("carol-1, added after the join, is no longer admitted")
	}
	if slices.Contains(st.ApproversOf("db", "group:db"), "bob@example.com") {
		t.Error("bob approves db again: the root's narrowing of the approvers is undone")
	}
	if m, ok := st.Admits(kid(t, kBob)); ok && slices.Contains(m.Groups, "db") {
		t.Error("bob-1 is in group db again: the root's move is undone")
	}
	if admits(f, kEvil) {
		t.Error("the log admits mal's new key, after mal-1's removal, with no entry of the root or an admin for it")
	}
	c, err := ParseCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.log.CheckCheckpoint(c); err != nil {
		t.Errorf("the admin's checkpoint of the head is refused now (a verifier fails closed): %v", err)
	}
}

// Nothing the organisation appends on its own head brings its entries back:
// the fork is chosen at the invite's entry, below every later one, and no
// entry revokes a one-shot key. Removing mal's person denies mal's new key
// and leaves the chain where the second use put it.
func TestSecondUseOutlastsThePersonsRemoval(t *testing.T) {
	t.Parallel()
	f, invite, join, kCarol := forkOrg(t)
	// The organisation removes mal's person on its head before the fork
	// is seen (so the append is the sequencer's, on the true head).
	f.must(kRoot, OpPersonRemove, PersonRemove{Email: "mal@example.com"})
	headBefore, _ := f.log.Head()

	kEvil := key(15)
	if err := f.log.Merge(secondUse(t, f, invite, join, kEvil)); err != nil {
		t.Fatal(err)
	}
	if admits(f, kEvil) {
		t.Error("the log admits the removed person's new key")
	}
	if head, n := f.log.Head(); head != headBefore {
		t.Errorf("a removed person's invite key moved the head to entry %d", n)
	}
	if !admits(f, kCarol) {
		t.Error("carol-1 is no longer admitted: a removed person's one-shot key still forks the log")
	}
}

// The sequencer refuses the second use (Append: not on the head), so its
// log and a holder's part for good: the next entry it sequences extends a
// chain the holder no longer chooses.
func TestSequencerAndHolderPartAfterASecondUse(t *testing.T) {
	t.Parallel()
	f, invite, join, _ := forkOrg(t)
	second := secondUse(t, f, invite, join, key(15))
	if err := f.log.Append(second, t0); err == nil {
		t.Fatal("the sequencer appended a second use of the invite")
	}
	holder := New(f.log.org)
	if err := holder.Merge(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	if err := holder.Merge(second); err != nil {
		t.Fatal(err)
	}
	kDan := key(16)
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "dan@example.com"})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kDan), Machine: "dan-1", Person: "dan@example.com", Groups: []string{"web"}})
	if err := holder.Merge(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	if _, ok := holder.State().Admits(kid(t, kDan)); !ok {
		t.Error("dan-1, added by the root on the sequencer's head after the fork, is not admitted by a holder of every entry")
	}
}

// A member machine signs an entry on the log's head (a code for its own
// person: any member may), never sends it to the sequencer, and hands it to
// a holder in a session before the organisation's next entry arrives. The
// holder holds it and does not choose it: the sequencer's next entry, on
// the same parent, is taken as it arrives. Before, the holder's chain ended
// at the member's entry whenever its id was the lower.
func TestPeersEntryOnTheHeadIsHeldNotChosen(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	holder := New(f.log.org)
	if err := holder.Merge(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	head, n := f.log.Head()
	ahead := f.on(head, n, kAna, OpCode, Code{Key: enc(t, kCode), Person: "ana@example.com", Groups: []string{"web"}, Names: []string{"*"}, Expires: exp})
	if err := holder.Hold(ahead); err != nil {
		t.Fatal(err)
	}
	if !holder.Valid(id(t, ahead)) {
		t.Fatal("setup: the member's code is not valid on the head")
	}
	if h, _ := holder.Head(); h != head {
		t.Fatal("a peer's entry on the head was chosen")
	}
	if fk := holder.Forks(); len(fk) != 0 {
		t.Fatalf("forks %+v before any entry competes", fk)
	}
	kDan := key(16)
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "dan@example.com"})
	f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kDan), Machine: "dan-1", Person: "dan@example.com", Groups: []string{"web"}})
	if err := holder.Merge(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	want, _ := f.log.Head()
	if h, _ := holder.Head(); h != want {
		t.Fatal("the holder's head is not the sequencer's")
	}
	if _, ok := holder.State().Admits(kid(t, kDan)); !ok {
		t.Error("dan-1, sequenced after a member handed the holder its own entry on the head, is not admitted")
	}
	fk := holder.Forks()
	if len(fk) != 1 || fk[0].Refused != id(t, ahead) || fk[0].By != kid(t, kAna) || fk[0].Op != OpCode || fk[0].N != n+1 {
		t.Fatalf("forks %+v, want ana's code refused at %d", fk, n+1)
	}
	// The sequencer's channel hands the peer's entry too (a sequencer
	// that sequenced two chains): it came later, it stays refused.
	if err := holder.Merge(ahead); err != nil {
		t.Fatal(err)
	}
	if h, _ := holder.Head(); h != want {
		t.Fatal("an entry the sequencer's channel handed later replaced the one it handed first")
	}
}

// A peer's removal on a branch the holder does not choose still denies
// (MemberLog.tla Removed: any valid removal seen), and the holder's file
// keeps it apart from the sequenced entries: read back, the chain and the
// denial are the same, the peer's entries still never chosen.
func TestFileKeepsTheChainAndThePeersEntries(t *testing.T) {
	t.Parallel()
	f, invite, join, kCarol := forkOrg(t)
	holder := New(f.log.org)
	if err := holder.Merge(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	head, n := f.log.Head()
	second := secondUse(t, f, invite, join, key(15))
	rm := f.on(head, n, kAna, OpMachineRemove, MachineRemove{Key: kid(t, kAna)}) // ana's own machine, by itself
	ahead := f.on(head, n, kBob, OpCode, Code{Key: enc(t, kCode), Person: "bob@example.com", Names: []string{"*"}, Expires: exp})
	if err := holder.Hold(second, rm, ahead); err != nil {
		t.Fatal(err)
	}
	// A checkpoint of the sequencer's head: the file keeps its order.
	c, err := ParseCheckpoint(cpLine(t, kRoot, NewCheckpoint(f.log, nil, Numbers{}, t0)))
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Anchor(c); err != nil {
		t.Fatal(err)
	}
	file := holder.File()
	seq, peers := SplitFile(file)
	if len(peers) != 3 || len(seq) != len(f.log.Lines()) {
		t.Fatalf("the file holds %d sequenced and %d peers' lines, want %d and 3", len(seq), len(peers), len(f.log.Lines()))
	}
	back := New(f.log.org)
	if err := back.Merge(seq...); err != nil {
		t.Fatal(err)
	}
	if err := back.Hold(peers...); err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string]*Log{"the holder": holder, "the holder read back": back} {
		if h, _ := l.Head(); h != head {
			t.Errorf("%s: the head is not the sequencer's", name)
		}
		st := l.State()
		if _, ok := st.Admits(kid(t, kCarol)); !ok {
			t.Errorf("%s: carol-1 is not admitted", name)
		}
		if _, ok := st.Admits(kid(t, kAna)); ok {
			t.Errorf("%s: ana-1's removal, held from a peer, does not deny", name)
		}
		if len(l.Forks()) != 1 {
			t.Errorf("%s: forks %+v, want the second use alone (the others are on the head)", name, l.Forks())
		}
	}
	if string(back.File()) != string(file) {
		t.Error("the file read back and written again differs")
	}
	// A file without the mark: every line sequenced, in its order.
	plain := append(bytes.Join(f.log.Lines(), []byte("\n")), '\n')
	if s, p := SplitFile(plain); len(p) != 0 || len(s) != len(f.log.Lines()) {
		t.Errorf("a file with no peers' lines split into %d and %d", len(s), len(p))
	}
	if _, err := Parse([]byte(PeersMark)); err == nil {
		t.Error("the mark parses as an entry")
	}
}

// A member's sibling of an earlier entry the root did not sign (here an
// admin's), ground to a lower id, changes nothing at a holder, from a
// peer or on the sequencer's channel: the root's later machine-move and
// approvers entries stand, and the newest checkpoint checks.
func TestLowerIDSiblingKeepsTheRootsLaterEntries(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpApprovers, Approvers{Service: "db", Place: "group:db", Persons: []string{"ana@example.com"}})
	prev, n := f.log.Head()
	adm := f.must(kAdmin, OpPersonAdd, PersonAdd{Email: "carol@example.com"})
	f.must(kRoot, OpMachineMove, MachineMove{Key: kid(t, kAna), Groups: nil}) // the root takes ana-1 out of its groups
	f.must(kRoot, OpApprovers, Approvers{Service: "db", Place: "group:db", Persons: []string{"bob@example.com"}, MaxS: 60})
	newest := cpLine(t, kRoot, NewCheckpoint(f.log, nil, Numbers{}, t0.Add(time.Hour)))
	// ana-1 signs a code for its own person on the admin entry's parent,
	// with a lower id than the admin's entry.
	var sib []byte
	for i := 0; i < 200 && sib == nil; i++ {
		line := f.on(prev, n, kAna, OpCode, Code{Key: enc(t, key(byte(40+i))), Person: "ana@example.com", Groups: []string{"ops"}, Names: []string{"*"}, Expires: exp})
		if id(t, line) < id(t, adm) {
			sib = line
		}
	}
	if sib == nil {
		t.Fatal("no lower sibling in 200 tries")
	}
	for way, take := range map[string]func(*Log, ...[]byte) error{"a peer's": (*Log).Hold, "a sequenced": (*Log).Merge} {
		v := New(f.log.org)
		if err := v.Merge(f.log.Lines()...); err != nil {
			t.Fatal(err)
		}
		if err := take(v, sib); err != nil {
			t.Fatal(err)
		}
		st := v.State()
		if gs := st.Machines[kid(t, kAna)].Groups; len(gs) != 0 {
			t.Errorf("after %s sibling entry ana-1 has groups %v again", way, gs)
		}
		if ap := st.ApproversOf("db", "group:db"); !slices.Equal(ap, []string{"bob@example.com"}) {
			t.Errorf("after %s sibling entry the approvers of db are %v", way, ap)
		}
		if err := cpCheck(v, newest); err != nil {
			t.Errorf("after %s sibling entry the newest checkpoint: %v", way, err)
		}
		if fk := v.Forks(); len(fk) != 1 || fk[0].Refused != id(t, sib) || fk[0].By != kid(t, kAna) {
			t.Errorf("after %s sibling entry: forks %+v, want ana-1's entry refused", way, fk)
		}
	}
}
