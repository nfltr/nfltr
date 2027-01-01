// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"bytes"
	"crypto"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The entries an organisation's log holds from before codes named names
// (codescope.go, OLD ENTRIES): read, never written, and no such code enrols
// a machine more.

// oldScope is an old code body for ana in groups.
func oldScope(t testing.TB, k string, groups ...string) oldCode {
	t.Helper()
	return oldCode{Key: k, Person: "ana@example.com", Groups: append([]string{}, groups...), Expires: exp}
}

// read merges line, an entry on the head, as a reader of a published log does,
// and reports whether the chain took it.
func (f *fx) read(line []byte) bool {
	f.t.Helper()
	if err := f.log.Merge(line); err != nil {
		f.t.Fatal(err)
	}
	h, _ := f.log.Head()
	return h == id(f.t, line)
}

// fork is f's log apart: what is read there is not in f's.
func (f *fx) fork() *fx { return &fx{t: f.t, log: f.log.copyLog()} }

// TestOldOrganisationReads: the member log of an organisation made by the
// nfltr of before (release main 2ac18cef: nfltr org init on mac, nfltr
// machines add for vm and site on mac and for web on vm, itself a code's
// machine) reads whole. Its head is the one that nfltr computed, no byte
// of it is written anew, and its codes gave no machine a power.
func TestOldOrganisationReads(t *testing.T) {
	t.Parallel()
	const (
		org     = "6b536da8d5cf603cdd6aa1e3f9f08a9e221f88dbb7a41908b7652ec70fe1bc97"
		oldHead = "9865de8e2624a827723e48e01f9a11304d8573add2487e0fbd378c0109b3c410" // Log.Head
	)
	file, err := os.ReadFile("testdata/old-org.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := SplitFile(file)
	l := New(org)
	if err := l.Merge(lines...); err != nil {
		t.Fatalf("the old log: %v", err)
	}
	if h, n := l.Head(); h != oldHead || n != 11 {
		t.Fatalf("head %d %s, want 11 %s", n, h, oldHead)
	}
	if !bytes.Equal(l.File(), file) {
		t.Fatal("the log written back is not the old log's bytes")
	}
	st := l.State()
	var names []string
	for k, m := range st.Machines {
		names = append(names, m.Machine)
		if len(m.May) != 0 || m.Code == "" {
			t.Errorf("%s holds %v of code %q, want no power, of its code", m.Machine, m.May, m.Code)
		}
		if _, admin := st.Admins[k]; admin != (m.Machine == "mac") {
			t.Errorf("%s: admin %v; the root made mac one, no code did", m.Machine, admin)
		}
	}
	if slices.Sort(names); !slices.Equal(names, []string{"mac", "site", "vm", "web"}) {
		t.Fatalf("machines %v", names)
	}
	if cs := st.Codes(); len(cs) != 4 || cs[0].Spent != 1 || len(cs[0].May) != 0 {
		t.Fatalf("codes %+v, want four, each spent, of no power", cs)
	}
}

// TestOldCodeIsReadNotWritten: the sequencer appends no old code, whoever
// signs it; a reader takes one under the rule it was written under and
// gives its machine no power; and none counts after a code that names
// names, so a log of this nfltr takes no step back.
func TestOldCodeIsReadNotWritten(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	line := f.sign(kRoot, OpCode, oldScope(t, enc(t, kCode), "web"))
	if err := f.log.Append(line, t0); !errors.Is(err, ErrAuthority) || !strings.Contains(err.Error(), "update nfltr on that machine, then run nfltr machines add again") {
		t.Fatalf("the sequencer on an old code: %v, want a refusal naming the next command", err)
	}
	if !f.read(line) {
		t.Fatal("the reader refuses the root's old code")
	}
	if !f.read(f.sign(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "vm"})) {
		t.Fatal("the reader refuses the old code's redeem")
	}
	m := machine(f, kNew)
	if m.Machine != "vm" || !slices.Equal(m.Groups, []string{"web"}) || len(m.May) != 0 {
		t.Fatalf("the old code's machine %+v, want vm in web with no power", m)
	}
	// Its machine made codes inside its own person and groups, and none
	// outside them.
	outside := oldScope(t, enc(t, key(30)), "db")
	other := oldScope(t, enc(t, key(30)), "web")
	other.Person = "bob@example.com"
	for what, b := range map[string]oldCode{"a group it lacks": outside, "another person": other} {
		if f.fork().read(f.sign(kNew, OpCode, b)) {
			t.Errorf("a machine's old code for %s is taken", what)
		}
	}
	if !f.read(f.sign(kNew, OpCode, oldScope(t, enc(t, key(31)), "web"))) {
		t.Fatal("the reader refuses an old code a member made inside its own groups")
	}
	// The same machine makes no code of today's form.
	f.refused(kNew, OpCode, scope(t, key(32), func(c *Code) { c.Groups = []string{"web"} }))
	f.must(kRoot, OpCode, scope(t, key(33), nil))
	if f.read(f.sign(kRoot, OpCode, oldScope(t, enc(t, key(34)), "web"))) {
		t.Fatal("an old code counts after a code that names names")
	}
}

// TestOldCodeOutlivesItsMakerOnlyInTheChain: an old log may hold a redeem
// after the removal of the code's maker, which that rule took; it reads.
// The sequencer takes none now.
func TestOldCodeOutlivesItsMakerOnlyInTheChain(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	if !f.read(f.sign(kAna, OpCode, oldScope(t, enc(t, kCode)))) {
		t.Fatal("the reader refuses a member's old code")
	}
	f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})
	redeem := f.sign(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "vm"})
	var ce *CodeError
	if err := f.log.Append(redeem, t0); !errors.As(err, &ce) || ce.Why != CodeOld {
		t.Fatalf("the sequencer: %v, want %q", err, CodeOld)
	}
	if !f.read(redeem) {
		t.Fatal("the reader refuses a redeem the old rule took")
	}
	if f.read(f.sign(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "vm-2"})) {
		t.Fatal("an old code enrols a second machine")
	}
}

// TestOldCodeEnrolsNoMachine: an old code no machine had used enrols none,
// also while the log holds no code of today and its maker is still there:
// the sequencer refuses its redeem, a joining machine is told before it
// signs (CheckRedeem), both with the next command, and the listings count
// no use left. A redeem of it that an issuer of before took stays read, also
// after a code that names names. (CodeScope.tla NoOldUse; mutant
// old-code-enrols.)
func TestOldCodeEnrolsNoMachine(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	if !f.read(f.sign(kRoot, OpCode, oldScope(t, enc(t, kCode), "web"))) {
		t.Fatal("the reader refuses the root's old code")
	}
	refused := func(when string) {
		t.Helper()
		redeem := f.sign(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "vm"})
		for by, err := range map[string]error{"the sequencer": f.log.Append(redeem, t0), "CheckRedeem": f.log.State().CheckRedeem(kid(t, kCode), "vm")} {
			var ce *CodeError
			if !errors.As(err, &ce) || ce.Why != CodeOld || !strings.Contains(err.Error(), "run nfltr machines add NAME") {
				t.Errorf("%s, %s: %v, want %q naming the next command", when, by, err, CodeOld)
			}
		}
		if admits(f, kNew) {
			t.Errorf("%s: the old code enrolled a machine", when)
		}
		if c, ok := f.log.State().Code(kid(t, kCode)); !ok || c.Left() != 0 || c.Stopped != CodeOld {
			t.Errorf("%s: the code is listed with %d uses left, stopped %q", when, c.Left(), c.Stopped)
		}
	}
	refused("before the first new code")
	f.must(kRoot, OpCode, scope(t, key(50), nil))
	refused("after it")
	if !f.read(f.sign(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "vm"})) {
		t.Fatal("the reader refuses a redeem an issuer of before took")
	}
	if m := machine(f, kNew); m.Machine != "vm" || len(m.May) != 0 {
		t.Fatalf("its machine %+v, want vm of no power", m)
	}
	if err := f.log.State().CheckRedeem(kid(t, kCode), "vm-2"); err == nil {
		t.Fatal("a second machine by the old code is not refused")
	}
}

// TestOldLogGoesOn: a log with every kind of old entry (codes of the root's
// and of a machine an old code enrolled, their redeems, one code unused, a
// removal by a machine of no power) goes on: a member who replays it from
// its first entry has the sequencer's head, machines and powers, both take
// what follows (a code of today that names powers, its machine and that
// machine's own code), no fork is seen, no old byte changes, and the old
// machines hold nothing after it either.
func TestOldLogGoesOn(t *testing.T) {
	t.Parallel()
	f := oldFleet(t)
	if !f.read(f.sign(kNew, OpCode, oldScope(t, enc(t, key(42)), "web"))) || !f.read(f.sign(key(42), OpRedeem, Redeem{Key: enc(t, key(60)), Machine: "site"})) || !f.read(f.sign(kRoot, OpCode, oldScope(t, enc(t, key(43)), "web"))) || !f.read(oldRemoval(f)) {
		t.Fatal("the reader refuses an old code, a redeem of one or an old removal")
	}
	old := f.log.File()
	member := New(f.log.org)
	same := func(when string) {
		t.Helper()
		lines, _ := SplitFile(f.log.File())
		if err := member.Merge(lines...); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		h, n := f.log.Head()
		if mh, mn := member.Head(); mh != h || mn != n || int(n) != len(lines) {
			t.Fatalf("%s: the member's head is %d %s, the sequencer's %d %s of %d entries", when, mn, mh, n, h, len(lines))
		}
		if a, b := f.log.State().Machines, member.State().Machines; !reflect.DeepEqual(a, b) {
			t.Fatalf("%s: the machines are %v to the member, %v to the sequencer", when, b, a)
		}
		if len(f.log.Forks())+len(member.Forks()) != 0 {
			t.Fatalf("%s: forks %v, %v", when, f.log.Forks(), member.Forks())
		}
		for k, name := range map[string]string{kid(t, kNew): "vm", kid(t, key(60)): "site"} {
			if m := member.State().Machines[k]; m.Machine != name || len(m.May) != 0 || m.Code == "" {
				t.Fatalf("%s: %+v, want %s of its code with no power", when, m, name)
			}
		}
		if admits(f, kAna2) || member.State().Machines[kid(t, kAna2)].Key != "" {
			t.Fatalf("%s: web, removed, is a member again", when)
		}
	}
	same("the old log")
	f.must(kRoot, OpCode, scope(t, kCode, func(c *Code) { c.May = []string{MayAdmin, MayEnrol} }))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, key(61)), Machine: "ci-1"})
	f.must(key(61), OpCode, scope(t, key(44), nil))
	same("after new entries")
	if m := member.State().Machines[kid(t, key(61))]; !slices.Equal(m.May, []string{MayAdmin, MayEnrol}) {
		t.Fatalf("the new code's machine holds %v", m.May)
	}
	if !bytes.HasPrefix(member.File(), old) {
		t.Fatal("an old entry's bytes changed")
	}
}

// TestOldCodeFormIsExact: absent names are the old form's one encoding.
// Absent, null and empty names are three entries: none's signature or id
// is another's, and of the three only the absent ones are read as an old
// code. No other body off its canonical form is.
func TestOldCodeFormIsExact(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	const names = `"names":`
	body := func(insert string) string {
		b, err := Body(oldScope(t, enc(t, kCode), "web"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Replace(string(b), `"groups":`, insert+`"groups":`, 1)
	}
	line := func(b string) []byte {
		h, n := f.log.Head()
		l, err := Sign(kRoot, Entry{V: 1, Org: f.log.org, N: n + 1, Prev: h, Op: OpCode, At: at, Body: []byte(b)})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	absent, empty, null := line(body("")), line(body(names+"[],")), line(body(names+"null,"))
	a, err := Parse(absent)
	if err != nil {
		t.Fatalf("absent names: %v", err)
	}
	if !bytes.Contains(a.SignedBytes(), []byte(body(""))) {
		t.Fatalf("the signed bytes are not the entry's own: %s", a.SignedBytes())
	}
	for what, l := range map[string][]byte{"empty": empty, "null": null} {
		e, err := Parse(l)
		if err != nil {
			t.Fatalf("%s names: %v", what, err)
		}
		if e.ID() == a.ID() {
			t.Fatalf("%s names have the id of absent ones", what)
		}
		for _, x := range [][2]*Entry{{a, e}, {e, a}} { // the one's signature on the other's bytes
			forged := *x[0]
			forged.Sig = x[1].Sig
			if forged.Verify(kRoot.Public()) == nil {
				t.Fatalf("%s and absent names verify under one signature", what)
			}
		}
		if f.fork().read(l) {
			t.Fatalf("a code with %s names is taken", what)
		}
	}
	whole := body("")
	for what, b := range map[string]string{
		"another field order":  strings.Replace(strings.Replace(whole, `"groups":["web"],`, "", 1), `{"key"`, `{"groups":["web"],"key"`, 1),
		"powers, no names":     strings.Replace(whole, `"expires"`, `"may":["admin"],"expires"`, 1),
		"uses, no names":       strings.Replace(whole, `"expires"`, `"uses":2,"expires"`, 1),
		"no groups either":     strings.Replace(whole, `"groups":["web"],`, "", 1),
		"a field of no form":   strings.Replace(whole, `"expires"`, `"extra":1,"expires"`, 1),
		"a field twice":        strings.Replace(whole, `"expires"`, `"person":"ana@example.com","expires"`, 1),
		"names in other cases": body(`"Names":["*"],`),
	} {
		if b == whole {
			t.Fatalf("%s: the body did not change", what)
		}
		if _, err := Parse(line(b)); !errors.Is(err, ErrEntry) {
			t.Errorf("%s: %v, want ErrEntry", what, err)
		}
	}
	if _, err := Parse(bytes.Replace(absent, []byte(`,"groups"`), []byte(`, "groups"`), 1)); !errors.Is(err, ErrEntry) {
		t.Errorf("a space: %v, want ErrEntry", err)
	}
	// Only a code has an old form.
	h, n := f.log.Head()
	l, err := Sign(kRoot, Entry{V: 1, Org: f.log.org, N: n + 1, Prev: h, Op: OpMachineAdd, At: at, Body: []byte(`{"key":"k","machine":"m","person":"p"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(l); !errors.Is(err, ErrEntry) {
		t.Errorf("a machine-add without groups: %v, want ErrEntry", err)
	}
}

// TestOldOrganisationWithARemovalReads: the log of an old organisation as
// TestOldOrganisationReads's, on whose machine vm nfltr machines revoke web
// ran last: web stays removed, and the head is the removal, as that nfltr
// computed it.
func TestOldOrganisationWithARemovalReads(t *testing.T) {
	t.Parallel()
	file, err := os.ReadFile("testdata/old-org-revoked.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := SplitFile(file)
	l := New("18e4bf86464e360bd0051333238735bddaf9739cfdc97a94a9fdfc4e7fa0a92f")
	if err := l.Merge(lines...); err != nil {
		t.Fatal(err)
	}
	if h, n := l.Head(); h != "026c38e9ed6302f2210ef59c529a2a76e62bf8d62691394be88640f14411e6bc" || n != 12 {
		t.Fatalf("head %d %s, want 12, the removal", n, h)
	}
	st := l.State()
	for _, m := range st.Machines {
		if m.Machine == "web" {
			t.Fatal("web, revoked before the update, is a member again")
		}
	}
	if len(st.Machines) != 3 {
		t.Fatalf("%d machines, want mac, vm and site", len(st.Machines))
	}
}

// oldFleet is an old organisation's log: ana's machines vm (kNew) and web
// (kAna2), each of an old code of the root's, both of no power.
func oldFleet(t *testing.T) *fx {
	t.Helper()
	f := newOrg(t)
	for i, m := range []struct {
		k    crypto.Signer
		name string
	}{{kNew, "vm"}, {kAna2, "web"}} {
		code := key(byte(40 + i))
		if !f.read(f.sign(kRoot, OpCode, oldScope(t, enc(t, code), "web"))) {
			t.Fatal("the reader refuses the root's old code")
		}
		if !f.read(f.sign(code, OpRedeem, Redeem{Key: enc(t, m.k), Machine: m.name})) {
			t.Fatal("the reader refuses the old code's redeem")
		}
	}
	return f
}

// oldRemoval is vm's removal of web on the head of an oldFleet's log, which
// no power of vm's covers: only the old rule takes it.
func oldRemoval(f *fx) []byte {
	return f.sign(kNew, OpMachineRemove, MachineRemove{Key: kid(f.t, kAna2)})
}

// TestOldRemovalReads: an old log may hold a removal a machine of an old
// code signed for another machine of its person (nfltr machines revoke,
// and nfltr machines cancel's throwaway key, on any machine of the
// person). It reads, so the removed machine stays removed and what follows
// stays on the chain. Refused, the reader brought the machine back and
// sequenced its next entry beside the removal: a fork. Its four limits are
// the four tests below, each with the mutant that removes it.
func TestOldRemovalReads(t *testing.T) {
	t.Parallel()
	f := oldFleet(t)
	if f.fork().read(f.sign(kNew, OpMachineRemove, MachineRemove{Key: kid(t, kBob)})) {
		t.Fatal("a removal of another person's machine is taken")
	}
	if !f.read(oldRemoval(f)) {
		t.Fatal("the reader refuses the old removal")
	}
	if admits(f, kAna2) {
		t.Fatal("the machine an old log removed is a member again")
	}
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "di@example.com"})
	if len(f.log.Forks()) != 0 {
		t.Fatalf("forks %v", f.log.Forks())
	}
}

// TestOldRemovalEndsAtTheFirstNewCode: after the log's first code of
// today's form no reader takes an old removal, also once that code is
// cancelled, and in a log read again from its file.
// Mutant old-remove-after-new.
func TestOldRemovalEndsAtTheFirstNewCode(t *testing.T) {
	t.Parallel()
	f := oldFleet(t)
	if !f.fork().read(oldRemoval(f)) {
		t.Fatal("before the first new code: the log takes no old removal")
	}
	code := f.must(kRoot, OpCode, scope(t, key(50), nil))
	closed := func(when string) {
		t.Helper()
		again := &fx{t: t, log: New(f.log.org)}
		lines, _ := SplitFile(f.log.File())
		if err := again.log.Merge(lines...); err != nil {
			t.Fatal(err)
		}
		for _, l := range []*fx{f.fork(), again} {
			if l.read(oldRemoval(l)) || !admits(l, kAna2) {
				t.Errorf("%s: an old removal counts", when)
			}
		}
	}
	closed("after a code that names names")
	f.must(kRoot, OpCodeCancel, CodeCancel{Code: id(t, code)})
	closed("after that code was cancelled")
	// A machine of today's code that names no power removes no other,
	// whoever reads it (TestCodeRemovesWithinCode has the rest).
	f = newOrg(t)
	f.must(kRoot, OpCode, scope(t, kCode, nil))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "ci-1"})
	if f.read(f.sign(kNew, OpMachineRemove, MachineRemove{Key: kid(t, kAna)})) || !admits(f, kAna) {
		t.Fatal("a machine of no power removed another machine")
	}
}

// TestOldRemovalOnAnotherBranchDeniesNothing: a removal within today's rule
// denies from any branch (TestRemovalFromAnyBranch); an old one, on a
// branch the log did not choose, removes no machine.
// Mutant old-remove-on-any-branch.
func TestOldRemovalOnAnotherBranchDeniesNothing(t *testing.T) {
	t.Parallel()
	f := oldFleet(t)
	line := oldRemoval(f)
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "di@example.com"})
	if f.read(line) {
		t.Fatal("the removal took the chain: it is on no other branch")
	}
	if !f.log.Valid(id(t, line)) {
		t.Fatal("the removal is not valid on its branch: nothing is tested")
	}
	if !admits(f, kAna2) {
		t.Fatal("an old removal on a losing branch removed a machine")
	}
}

// TestOldRemovalFromAPeerDeniesNothing: a session peer hands over an old
// removal on this log's own head (Hold). It is held, not sequenced, and
// removes no machine. Mutants old-remove-from-a-peer (its entry is chosen)
// and old-remove-peer-denies (it denies off the chain).
func TestOldRemovalFromAPeerDeniesNothing(t *testing.T) {
	t.Parallel()
	f := oldFleet(t)
	line := oldRemoval(f)
	head, _ := f.log.Head()
	if err := f.log.Hold(line); err != nil {
		t.Fatal(err)
	}
	if !f.log.Valid(id(t, line)) || len(f.log.Peers()) != 1 {
		t.Fatal("the peer's removal is not held as a valid entry: nothing is tested")
	}
	if h, _ := f.log.Head(); h != head {
		t.Error("a peer's old removal became the head")
	}
	if !admits(f, kAna2) {
		t.Error("a peer's old removal removed a machine")
	}
}

// TestOldRemovalIsNotSequenced: the sequencer appends no old removal, also
// while it would read one, and nfltr machines revoke is told so before it
// signs (CheckRemove). Mutant old-remove-written.
func TestOldRemovalIsNotSequenced(t *testing.T) {
	t.Parallel()
	f := oldFleet(t)
	head, _ := f.log.Head()
	if err := f.log.Append(oldRemoval(f), t0); !errors.Is(err, ErrAuthority) || !strings.Contains(err.Error(), "names neither manage-own nor admin") {
		t.Errorf("the sequencer on a powerless machine's removal: %v, want a refusal", err)
	}
	if h, _ := f.log.Head(); h != head || !admits(f, kAna2) {
		t.Error("the sequencer appended an old removal")
	}
	if err := f.log.State().CheckRemove(kid(t, kNew), kid(t, kAna2)); !errors.Is(err, ErrAuthority) {
		t.Errorf("CheckRemove: %v, want ErrAuthority", err)
	}
}
