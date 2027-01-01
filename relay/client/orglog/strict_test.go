// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Each rule of strict.go: a member that is handed the entry as the sequencer's
// refuses it where two keys decide the organisation, and takes it in a log
// from before, where another member took it.
func TestMembersHoldTheSequencersRules(t *testing.T) {
	t.Parallel()
	in := func(d time.Duration) string { return t0.Add(d).Format(time.RFC3339) }
	code := func(d time.Duration) Code { return scope(t, kCode, func(c *Code) { c.Expires = in(d) }) }
	invite := func(d time.Duration) Invite {
		return Invite{Key: enc(t, kInv), Email: "di@example.com", Expires: in(d)}
	}
	add := func(name string) MachineAdd {
		return MachineAdd{Key: enc(t, kNew), Machine: name, Person: "ana@example.com"}
	}
	long := MaxCodeLife + MaxEntryAhead
	for _, c := range []struct {
		name, op string
		bad, ok  any
		why      string
	}{
		{"a code that lives too long", OpCode, code(long + time.Second), code(long), "more than 30 days after its own date"},
		{"an invite that lives too long", OpInvite, invite(long + time.Second), invite(long), "more than 30 days after its own date"},
		{"a code of the old form", OpCode, oldScope(t, enc(t, kCode)), code(time.Hour), "names no names"},
		{"a machine name that is no DNS label", OpMachineAdd, add("Ana_9"), add("ana-9"), "not a lowercase DNS label"},
		{"a machine name of 64 letters", OpMachineAdd, add(strings.Repeat("a", 64)), add(strings.Repeat("a", 63)), "not a lowercase DNS label"},
	} {
		before, joint := newOrg(t), jointOrg(t)
		if !before.fork().read(before.sign(kRoot, c.op, c.bad)) {
			t.Errorf("%s: a log from before the rule stops at it", c.name)
		}
		bad := joint.sign(kRoot, c.op, c.bad)
		if f := joint.fork(); f.read(bad) {
			t.Errorf("%s: a member takes it from the sequencer", c.name)
		} else if err := f.log.why(mustParse(t, bad)); !errors.Is(err, ErrAuthority) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: refused for %v, want %q", c.name, err, c.why)
		}
		if !joint.fork().read(joint.sign(kRoot, c.op, c.ok)) {
			t.Errorf("%s: the good one beside it is refused", c.name)
		}
	}
}

// The rules hold from the first key change two keys sign: an organisation of
// a release before keeps what it has, a name too, and takes no more of it.
func TestStrictRulesBeginAtTheFirstChangeByTwo(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	odd := func(k byte, name string) []byte {
		return f.sign(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, key(k)), Machine: name, Person: "ana@example.com"})
	}
	if !f.read(odd(60, "Ana_Laptop")) || !f.read(f.sign(kRoot, OpCode, oldScope(t, enc(t, kCode)))) {
		t.Fatal("setup: a log of before is refused")
	}
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)))
	if !admits(f, key(60)) {
		t.Error("the change by two keys put out a machine of before")
	}
	f.must(kRoot2, OpMachineRemove, MachineRemove{Key: kid(t, key(60))})
	next := func(k byte, name string) []byte {
		return f.sign(kRoot2, OpMachineAdd, MachineAdd{Key: enc(t, key(k)), Machine: name, Person: "ana@example.com"})
	}
	if f.fork().read(next(61, "Bob_Laptop")) {
		t.Error("a new name that is no DNS label is taken")
	}
	if !f.fork().read(next(61, "Ana_Laptop")) {
		t.Error("the machine of an old name cannot be added again under it")
	}
	from, breaches, err := Breaches(f.log.Lines())
	if err != nil || from == 0 {
		t.Fatalf("breaches: from %d, %v", from, err)
	}
	var got []string
	for _, b := range breaches {
		got = append(got, b.Op)
	}
	if s := strings.Join(got, " "); s != OpMachineAdd+" "+OpCode {
		t.Errorf("breaches %q, want the machine and the code of before", s)
	}
}

// An old removal, which today's rule for removals refuses, ends there too.
func TestOldRemovalEndsAtTheFirstChangeByTwo(t *testing.T) {
	t.Parallel()
	f := oldFleet(t)
	if !f.fork().read(oldRemoval(f)) {
		t.Fatal("setup: a log of before refuses its old removal")
	}
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)))
	if f.read(oldRemoval(f)) || !admits(f, kAna2) {
		t.Error("an old removal counts after a change by two keys")
	}
}

// Breaches names a date the entries after it contradict: no member can
// refuse it (strict.go), the sequencer does.
func TestBreachesNamesADateAhead(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	b, err := Body(PersonAdd{Email: "cy@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	dated := func(d time.Duration, email string) []byte {
		h, n := f.log.Head()
		b, err = Body(PersonAdd{Email: email})
		if err != nil {
			t.Fatal(err)
		}
		line, err := Sign(kRoot, Entry{V: 1, Org: f.log.org, N: n + 1, Prev: h, Op: OpPersonAdd, At: t0.Add(d).Format(time.RFC3339), Body: b})
		if err != nil {
			t.Fatal(err)
		}
		return line
	}
	if !f.read(dated(MaxEntryAhead, "cy@example.com")) || !f.read(dated(48*time.Hour, "di@example.com")) || !f.read(dated(0, "ed@example.com")) {
		t.Fatal("setup: a member refuses a date")
	}
	from, breaches, err := Breaches(f.log.Lines())
	if err != nil || from != 0 || len(breaches) != 1 || !breaches[0].Issuer || !errors.Is(breaches[0].Why, errDatedAhead) || breaches[0].At != t0.Add(48*time.Hour).Format(time.RFC3339) {
		t.Fatalf("from %d, breaches %v, %v; want the one entry dated two days ahead", from, breaches, err)
	}
	if err := f.log.Append(dated(48*time.Hour, "fi@example.com"), t0); !errors.Is(err, ErrDate) {
		t.Errorf("the sequencer takes an entry dated two days ahead: %v", err)
	}
}

// An unspent code of the old form enrols nobody once the strict rules began:
// not at the sequencer, and not at a member an issuer taken over hands the
// redeem.
func TestNoOldCodeEnrolsAfterTheStrictRulesBegin(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	if !f.read(f.sign(kRoot, OpCode, oldScope(t, enc(t, kCode)))) {
		t.Fatal("a log from before holds an old code")
	}
	redeem := Redeem{Key: enc(t, kNew), Machine: "v"}
	if b := f.fork(); !b.read(b.sign(kCode, OpRedeem, redeem)) {
		t.Fatal("a log from before holds an old code's redeem")
	}
	f.take(f.both(kRec1, kRec2, OpRotate, f.rotated(kRoot2)))
	if f.read(f.sign(kCode, OpRedeem, redeem)) || admits(f, kNew) {
		t.Error("a member takes a redeem of an old code after the first entry two keys sign")
	}
}

// Breaches names each entry with a bad name, not the first with it alone.
func TestBreachesNameEachEntryWithABadName(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	add := func(k byte) {
		if !f.read(f.sign(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, key(k)), Machine: "Odd_1", Person: "ana@example.com"})) {
			t.Fatal("a log from before holds the name")
		}
	}
	add(50)
	f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, key(50))})
	add(51)
	if _, out, err := Breaches(f.log.Lines()); err != nil || len(out) != 2 {
		t.Errorf("%d entries named, 2 add a machine with a bad name: %v", len(out), err)
	}
}
