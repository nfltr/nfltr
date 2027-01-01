// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
)

// reSig is line with its signature replaced by sig (raw bytes): the same
// signed bytes, so the same entry id.
func reSig(t testing.TB, line []byte, sig []byte) []byte {
	t.Helper()
	e, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	c := *e
	c.Sig = base64.StdEncoding.EncodeToString(sig)
	out, err := encode(&c)
	if err != nil {
		t.Fatal(err)
	}
	if id(t, out) != e.ID() || bytes.Equal(out, line) {
		t.Fatal("the copy is not another line of the same id")
	}
	return out
}

// holderOf is a second copy of f's log (a serving machine's).
func holderOf(t testing.TB, f *fx) *Log {
	t.Helper()
	l := New(f.log.org)
	if err := l.Merge(f.log.Lines()...); err != nil {
		t.Fatal(err)
	}
	return l
}

// An entry's id is the hash of its signed bytes, without the signature. A
// copy of the root's removal with a broken signature, handed to a holder
// before the real line (by the relay, by a session peer), is not kept: the
// real line is taken, removes the machine and is the head the holder
// gossips and writes (MemberLog.tla SignedHeld, mutant copy-unchecked).
func TestBadSignatureCopyDoesNotBlockTheEntry(t *testing.T) {
	t.Parallel()
	for way, take := range map[string]func(*Log, ...[]byte) error{"a peer's": (*Log).Hold, "a sequenced": (*Log).Merge} {
		f := newOrg(t)
		v := holderOf(t, f)
		removal := f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})
		poison := reSig(t, removal, []byte("not a signature at all"))
		if err := take(v, poison); !errors.Is(err, ErrEntry) {
			t.Fatalf("%s copy with a broken signature: %v, want it refused (ErrEntry)", way, err)
		}
		if slices.ContainsFunc(v.Lines(), func(l []byte) bool { return bytes.Equal(l, poison) }) {
			t.Fatalf("%s copy with a broken signature is held", way)
		}
		if err := v.Merge(removal); err != nil {
			t.Fatal(err)
		}
		if _, ok := v.State().Admits(kid(t, kAna)); ok {
			t.Errorf("after %s broken copy the holder still admits ana-1, whose removal it was then given", way)
		}
		if h, _ := v.Head(); h != id(t, removal) {
			t.Errorf("after %s broken copy the head is %s, not the removal", way, short(h))
		}
		if !slices.ContainsFunc(v.Lines(), func(l []byte) bool { return bytes.Equal(l, removal) }) {
			t.Errorf("after %s broken copy the holder does not keep the root's line", way)
		}
	}
}

// The copy and the entry in one call, and beside a member's sibling: the
// root's move stands.
func TestBadSignatureCopyBesideASibling(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	v := holderOf(t, f)
	prev, n := f.log.Head()
	move := f.must(kRoot, OpMachineMove, MachineMove{Key: kid(t, kAna), Groups: nil}) // the root takes ana-1 out of its groups
	sib := f.on(prev, n, kAna, OpCode, Code{Key: enc(t, kCode), Person: "ana@example.com", Groups: []string{"ops"}, Names: []string{"*"}, Expires: exp})
	if err := v.Merge(reSig(t, move, []byte("x")), move, sib); !errors.Is(err, ErrEntry) {
		t.Fatalf("Merge: %v, want the copy alone refused", err)
	}
	if gs := v.State().Machines[kid(t, kAna)].Groups; len(gs) != 0 {
		t.Errorf("the holder gives ana-1 groups %v: the root's move does not stand", gs)
	}
}

// An undelegation and a change of approvers are in the log alone (no CRL
// lists them): a broken copy handed first must not keep the admin an
// admin, its checkpoints taken, or the old approver standing.
func TestBadSignatureCopyOfALogOnlyChange(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpApprovers, Approvers{Service: "db", Place: "group:db", Persons: []string{"ana@example.com"}})
	v := holderOf(t, f)
	undeleg := f.must(kRoot, OpUndelegate, Undelegate{Key: kid(t, kAdmin)})
	change := f.must(kRoot, OpApprovers, Approvers{Service: "db", Place: "group:db", Persons: []string{"bob@example.com"}})
	_ = v.Hold(reSig(t, undeleg, []byte("not a signature at all")), reSig(t, change, []byte("x")))
	if err := v.Merge(undeleg, change); err != nil {
		t.Fatal(err)
	}
	st := v.State()
	if _, ok := st.Admins[kid(t, kAdmin)]; ok {
		t.Error("the holder still counts the undelegated admin an admin")
	}
	if err := cpCheck(v, cpLine(t, kAdmin, NewCheckpoint(v, nil, Numbers{}, t0))); err == nil {
		t.Error("the holder takes a checkpoint the undelegated admin signed")
	}
	if ap := st.ApproversOf("db", "group:db"); !slices.Equal(ap, []string{"bob@example.com"}) {
		t.Errorf("the approvers of db are %v, want bob alone", ap)
	}
}

// A line signed by a key no held entry binds is not kept (ErrSigner), in
// whatever number; handed after its signer's entry, or in one call with
// it in any order, it is.
func TestUnknownSignersLineIsNotKept(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	v := holderOf(t, f)
	before := len(v.Lines())
	head, n := f.log.Head()
	for i := range 20 {
		junk := f.on(head, n, key(byte(100+i)), OpPersonAdd, PersonAdd{Email: "x@example.com"})
		if err := v.Hold(junk); !errors.Is(err, ErrSigner) {
			t.Fatalf("a line a throwaway key signed: %v, want ErrSigner", err)
		}
	}
	if got := len(v.Lines()); got != before {
		t.Fatalf("the holder keeps %d lines, %d before the throwaway keys' lines", got, before)
	}
	// An invite and its join, the join first.
	invite := f.must(kRoot, OpInvite, Invite{Key: enc(t, kCode), Email: "cy@example.com", Expires: exp})
	join := f.must(kCode, OpJoin, Join{Key: enc(t, kNew), Machine: "cy-1"})
	if err := v.Merge(join); !errors.Is(err, ErrSigner) {
		t.Fatalf("a join before its invite: %v, want ErrSigner", err)
	}
	if err := v.Merge(join, invite); err != nil {
		t.Fatalf("a join and its invite in one call, the join first: %v", err)
	}
	if _, ok := v.State().Admits(kid(t, kNew)); !ok {
		t.Error("the joined machine is not admitted")
	}
	if h, _ := v.Head(); h != id(t, join) {
		t.Errorf("the head is %s, not the join", short(h))
	}
}
