// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"crypto"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The log's rule for a join code (spec/codescope/CodeScope.tla): one test
// per invariant the log holds; the mutants of testdata/mutants.txt of the
// model's names fail them.

// scope is a code body for ana's person: any name, no group, no power,
// one machine.
func scope(t testing.TB, k crypto.Signer, edit func(*Code)) Code {
	t.Helper()
	c := Code{Key: enc(t, k), Person: "ana@example.com", Names: []string{"*"}, Groups: []string{}, Expires: exp}
	if edit != nil {
		edit(&c)
	}
	return c
}

// stoppedFor: a redeem by k as name on the head is refused for why.
func (f *fx) stoppedFor(k crypto.Signer, m crypto.Signer, name, why string) {
	f.t.Helper()
	err := f.log.Append(f.sign(k, OpRedeem, Redeem{Key: enc(f.t, m), Machine: name}), t0)
	var ce *CodeError
	if !errors.Is(err, ErrAuthority) || !errors.As(err, &ce) || ce.Why != why {
		f.t.Fatalf("redeem as %s: %v, want a refusal for %q", name, err, why)
	}
	if got := f.log.State().CheckRedeem(kid(f.t, k), name); !errors.As(got, &ce) || ce.Why != why {
		f.t.Fatalf("CheckRedeem as %s: %v, want %q", name, got, why)
	}
	if admits(f, m) {
		f.t.Fatalf("the refused redeem as %s admits its key", name)
	}
}

func machine(f *fx, k crypto.Signer) Machine {
	f.t.Helper()
	m, ok := f.log.State().Admits(kid(f.t, k))
	if !ok {
		f.t.Fatal("the machine is not admitted")
	}
	return m
}

// TestCodeScopeOnly: a machine gets the name, the groups and the powers
// its code names, never what the request states or what its person holds
// (CodeScope.tla ScopeOnly; mutants name-from-request,
// groups-from-request, may-follows-person).
func TestCodeScopeOnly(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	code := f.must(kRoot, OpCode, scope(t, kCode, func(c *Code) {
		c.Names, c.Groups, c.Uses = []string{"web-3", "ci-*"}, []string{"web"}, 3
	}))
	for _, name := range []string{"web-4", "ci", "xci-1", "WEB-3", "*"} {
		f.stoppedFor(kCode, kNew, name, CodeName)
	}
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "web-3"})
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "ci-7"})
	// The root's own code, for a person whose other machine holds every
	// power: its machine holds none, the code named none.
	m := machine(f, kNew)
	if m.Machine != "web-3" || !slices.Equal(m.Groups, []string{"web"}) || len(m.May) != 0 || m.Code != id(t, code) {
		t.Fatalf("the code's machine is %+v, want web-3 in web with no power, of code %s", m, id(t, code))
	}
	if own := machine(f, kAna); !own.Can(MayAdmin) || !own.Can(MayApprove) || !own.Can(MayEnrol) || own.Code != "" {
		t.Fatalf("a machine the root added holds %v of code %q, want the powers its entry names and no code", own.May, own.Code)
	}
	// A code that names powers hands exactly those on.
	f.must(kRoot, OpCode, scope(t, key(20), func(c *Code) { c.May = []string{MayApprove} }))
	f.must(key(20), OpRedeem, Redeem{Key: enc(t, key(21)), Machine: "ana-phone"})
	if m := machine(f, key(21)); !slices.Equal(m.May, []string{MayApprove}) {
		t.Fatalf("powers %v, want approve only", m.May)
	}
	// A redeem states a key and a name, nothing else: one that states
	// groups or powers is no entry.
	body := []byte(`{"key":"` + enc(t, key(22)) + `","machine":"ci-8","groups":["db"],"may":["admin"]}`)
	h, n := f.log.Head()
	if line, err := Sign(kCode, Entry{V: 1, Org: f.log.org, N: n + 1, Prev: h, Op: OpRedeem, At: at, Body: body}); err != nil {
		t.Fatal(err)
	} else if _, err := Parse(line); !errors.Is(err, ErrEntry) {
		t.Fatalf("a redeem that states groups: %v, want ErrEntry", err)
	}
}

// TestCodeRemovesWithinCode: a machine removes another machine only of
// its own person, and only when its own log entry names manage-own or
// admin; with no such power it removes itself alone (CodeScope.tla
// RemovesWithinCode; mutants remove-follows-person, remove-any-person).
// The power is the entry's: nothing else the machine presents counts.
func TestCodeRemovesWithinCode(t *testing.T) {
	t.Parallel()
	// ana-1 (kAna, the root's) and the machine kNew that ana's code of
	// the powers may enrolled.
	joined := func(may ...string) *fx {
		f := newOrg(t)
		f.must(kAna, OpCode, scope(t, kCode, func(c *Code) { c.May = may }))
		f.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "ci-1"})
		f.must(kRoot, OpMachineAdd, MachineAdd{Key: enc(t, kAna2), Machine: "ana-2", Person: "ana@example.com"})
		return f
	}
	remove := func(k crypto.Signer) any { return MachineRemove{Key: kid(t, k)} }
	for _, may := range [][]string{nil, {MayApprove}, {MayEnrol}, {MayApprove, MayEnrol}} {
		f := joined(may...)
		for _, sibling := range []crypto.Signer{kAna, kAna2} {
			f.refused(kNew, OpMachineRemove, remove(sibling))
			if !admits(f, sibling) {
				t.Fatalf("a machine that may %v removed another machine of its person", may)
			}
			if err := f.log.State().CheckRemove(kid(t, kNew), kid(t, sibling)); !errors.Is(err, ErrAuthority) {
				t.Fatalf("CheckRemove by a machine that may %v: %v, want ErrAuthority", may, err)
			}
		}
		// Held as a peer's entry, on a branch, it denies nothing either.
		h, n := f.log.Head()
		_ = f.log.Merge(f.on(h, n, kNew, OpMachineRemove, remove(kAna)))
		if !admits(f, kAna) {
			t.Fatalf("a peer's removal signed by a machine that may %v removed its person's machine", may)
		}
		f.must(kNew, OpMachineRemove, remove(kNew)) // itself: always
		if admits(f, kNew) {
			t.Fatal("a machine that removed itself is admitted")
		}
	}
	for _, may := range [][]string{{MayManageOwn}, {MayAdmin}} {
		f := joined(may...)
		f.refused(kNew, OpMachineRemove, remove(kBob)) // another person's
		f.must(kNew, OpMachineRemove, remove(kAna))
		if admits(f, kAna) {
			t.Fatalf("a machine that may %v did not remove its person's machine", may)
		}
	}
	// A code hands manage-own on only from a machine that holds it.
	f := joined(MayEnrol)
	f.refused(kNew, OpCode, scope(t, key(60), func(c *Code) { c.May = []string{MayManageOwn} }))
}

// TestCodeScopeIsWellFormed: a code entry names at least one name, each a
// name or a prefix ending in *, powers of Powers, 1 to MaxCodeUses
// machines.
func TestCodeScopeIsWellFormed(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(*Code){
		"no name":          func(c *Code) { c.Names = nil },
		"an empty name":    func(c *Code) { c.Names = []string{""} },
		"a star inside":    func(c *Code) { c.Names = []string{"ci-*-x"} },
		"a name twice":     func(c *Code) { c.Names = []string{"a", "a"} },
		"an unknown power": func(c *Code) { c.May = []string{"root"} },
		"a power twice":    func(c *Code) { c.May = []string{MayAdmin, MayAdmin} },
		"too many uses":    func(c *Code) { c.Uses = MaxCodeUses + 1 },
		"negative uses":    func(c *Code) { c.Uses = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			newOrg(t).refused(kRoot, OpCode, scope(t, kCode, edit))
		})
	}
	f := newOrg(t)
	f.must(kRoot, OpCode, scope(t, kCode, func(c *Code) { c.Uses = MaxCodeUses }))
}

// TestCodeNoWideCode: the log takes no code that names more than its
// maker holds: a group or a power the maker lacks, another person, or any
// code from a machine that may not enrol; the refusal names what is
// outside. The root names anything (CodeScope.tla NoWideCode,
// ActsWithinCode's enrol; mutants make-unchecked, act-follows-person).
func TestCodeNoWideCode(t *testing.T) {
	t.Parallel()
	wide := func(f *fx, by crypto.Signer, want string, edit func(*Code)) {
		t.Helper()
		err := f.log.Append(f.sign(by, OpCode, scope(t, key(30), edit)), t0)
		if !errors.Is(err, ErrAuthority) || !strings.Contains(err.Error(), want) {
			t.Fatalf("a wide code: %v, want a refusal naming %q", err, want)
		}
		if err := f.log.State().CheckCode(kid(t, by), scope(t, key(30), edit)); !errors.Is(err, ErrAuthority) || !strings.Contains(err.Error(), want) {
			t.Fatalf("CheckCode of a wide code: %v, want a refusal naming %q", err, want)
		}
	}
	f := newOrg(t) // ana-1 is in ops and web and holds every power
	wide(f, kAna, "group db is outside the maker's groups", func(c *Code) { c.Groups = []string{"web", "db"} })
	wide(f, kAna, "person bob@example.com is not the maker's own", func(c *Code) { c.Person = "bob@example.com" })
	wide(f, kAdmin, "person bob@example.com is not the maker's own", func(c *Code) { c.Person = "bob@example.com" })
	f.must(kRoot, OpCode, scope(t, key(31), func(c *Code) { c.Person, c.Groups, c.May = "bob@example.com", []string{"db"}, Powers() }))
	f.must(kAdmin, OpCode, scope(t, key(32), func(c *Code) { c.Person, c.Groups, c.May = "ad@example.com", []string{"db"}, Powers() }))

	// ana's code hands on approve and enrol; its machine makes a code
	// inside that, and none with admin.
	f.must(kAna, OpCode, scope(t, kCode, func(c *Code) { c.Groups, c.May = []string{"web"}, []string{MayApprove, MayEnrol} }))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "ana-2"})
	wide(f, kAna2, "power admin is outside the maker's powers", func(c *Code) { c.May = []string{MayAdmin} })
	wide(f, kAna2, "group ops is outside the maker's groups", func(c *Code) { c.Groups = []string{"ops"} })
	inside := func(c *Code) { c.Groups, c.May = []string{"web"}, []string{MayApprove} }
	if err := f.log.State().CheckCode(kid(t, kAna2), scope(t, key(33), inside)); err != nil {
		t.Fatalf("CheckCode of a code inside its maker's authority: %v", err)
	}
	f.must(kAna2, OpCode, scope(t, key(33), inside))

	// A code's machine that was handed no enrol makes no code at all.
	f.must(key(33), OpRedeem, Redeem{Key: enc(t, kNew), Machine: "ana-3"})
	wide(f, kNew, "the maker may not enrol", nil)
	// Nor does a key that is no member.
	if err := f.log.Append(f.sign(kIss, OpCode, scope(t, key(34), nil)), t0); !errors.Is(err, ErrAuthority) {
		t.Fatalf("a code under a key that is no member: %v", err)
	}
}

// TestCodeNoEscalation: the maker's authority is compared again at each
// redeem: a code made in a group enrols no one once its maker left the
// group (CodeScope.tla NoEscalation; mutants no-attenuation,
// check-at-make-only).
func TestCodeNoEscalation(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	code := f.must(kAna, OpCode, scope(t, kCode, func(c *Code) { c.Groups, c.Uses = []string{"web"}, 2 }))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "ana-2"})
	f.must(kRoot, OpMachineMove, MachineMove{Key: kid(t, kAna), Groups: []string{"ops"}})
	f.stoppedFor(kCode, kNew, "ana-3", CodeOutgrown)
	if c, _ := f.log.State().Code(kid(t, kCode)); c.Stopped != CodeOutgrown || c.Left() != 0 || c.ID != id(t, code) {
		t.Fatalf("the code reads %+v, want outgrown with no use left", c)
	}
	if !admits(f, kAna2) {
		t.Fatal("the machine enrolled before the move is gone")
	}
	// Back in the group, the code's second use is open again.
	f.must(kRoot, OpMachineMove, MachineMove{Key: kid(t, kAna), Groups: []string{"web"}})
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "ana-3"})
}

// TestCodeUseBound: a code enrols its count of machines and no more, and
// the count is the redeems on the chain: a log read again from its lines
// refuses the same (CodeScope.tla UseBound; mutants count-ignored,
// uses-in-memory).
func TestCodeUseBound(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	f.must(kRoot, OpCode, scope(t, kCode, func(c *Code) { c.Uses = 2 }))
	f.must(kRoot, OpCode, scope(t, key(40), nil)) // uses unstated: one
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "a"})
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "b"})
	f.must(key(40), OpRedeem, Redeem{Key: enc(t, key(41)), Machine: "c"})
	f.stoppedFor(kCode, key(42), "d", CodeSpent)
	f.stoppedFor(key(40), key(42), "d", CodeSpent)

	again := &fx{t: t, log: New(f.log.Org())}
	if err := again.log.Merge(f.log.Chain()...); err != nil {
		t.Fatal(err)
	}
	again.stoppedFor(kCode, key(42), "d", CodeSpent)
	c, _ := again.log.State().Code(kid(t, kCode))
	if c.Uses != 2 || c.Spent != 2 || c.Left() != 0 || c.Stopped != "" {
		t.Fatalf("the code read again is %+v, want 2 of 2 spent", c)
	}
}

// TestCodeNoLateUse: the sequencer takes no redeem at or past the code's
// end, and no code entry that lives longer than MaxCodeLife
// (CodeScope.tla NoLateUse; mutant no-expiry).
func TestCodeNoLateUse(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	end := t0.Add(time.Hour)
	f.must(kRoot, OpCode, scope(t, kCode, func(c *Code) { c.Expires = end.Format(time.RFC3339) }))
	red := f.sign(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "late"})
	if err := f.log.Append(red, end); !errors.Is(err, ErrExpired) {
		t.Fatalf("a redeem at the code's end: %v, want ErrExpired", err)
	}
	if err := f.log.Append(red, end.Add(-time.Second)); err != nil {
		t.Fatalf("a redeem a second before the end: %v", err)
	}
	long := f.sign(kRoot, OpCode, scope(t, key(50), func(c *Code) { c.Expires = t0.Add(MaxCodeLife + time.Second).Format(time.RFC3339) }))
	if err := f.log.Append(long, t0); !errors.Is(err, ErrAuthority) || !strings.Contains(err.Error(), "more than 30 days") {
		t.Fatalf("a code that lives a second over the maximum: %v", err)
	}
	if h, _ := f.log.Head(); h == id(t, long) {
		t.Fatal("the refused code entry is the head")
	}
	f.must(kRoot, OpCode, scope(t, key(51), func(c *Code) { c.Expires = t0.Add(MaxCodeLife).Format(time.RFC3339) }))
}

// TestCodeCancel: a code-cancel entry names the code by its id; the
// maker, the root or an admin signs it; the code enrols no one after it,
// whatever uses it had left, and the machine it enrolled before stays,
// listed under it (CodeScope.tla NoUseAfterStop, Listed; mutants
// cancel-ignored, cancel-one-use).
func TestCodeCancel(t *testing.T) {
	t.Parallel()
	for _, by := range []struct {
		name string
		k    crypto.Signer
	}{{"the maker", kAna}, {"the root", kRoot}, {"an admin", kAdmin}} {
		t.Run(by.name, func(t *testing.T) {
			t.Parallel()
			f := newOrg(t)
			code := id(t, f.must(kAna, OpCode, scope(t, kCode, func(c *Code) { c.Uses = 3 })))
			f.must(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "ana-2"})
			f.refused(kBob, OpCodeCancel, CodeCancel{Code: code}) // another member's machine
			f.refused(by.k, OpCodeCancel, CodeCancel{Code: id(t, genesisLine(t))})
			f.must(by.k, OpCodeCancel, CodeCancel{Code: code})
			f.stoppedFor(kCode, kNew, "ana-3", CodeCancelled)
			f.refused(by.k, OpCodeCancel, CodeCancel{Code: code}) // once
			if m := machine(f, kAna2); m.Code != code {
				t.Fatalf("the machine enrolled before the cancel names code %q", m.Code)
			}
			cs := f.log.State().Codes()
			if len(cs) != 1 || cs[0].ID != code || cs[0].Spent != 1 || cs[0].Uses != 3 || cs[0].Stopped != CodeCancelled || cs[0].Left() != 0 {
				t.Fatalf("codes %+v, want the one cancelled code with 1 of 3 spent", cs)
			}
		})
	}
}

// TestCodeCancelOnALosingBranch: a cancel the log holds on a branch its
// chain did not take (a peer handed it, or it came second) still stops
// the code at the sequencer (CodeScope.tla NoUseAfterStop: like a
// removal, from any valid entry seen).
func TestCodeCancelOnALosingBranch(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"held", "sequenced second"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			f := newOrg(t)
			code := f.must(kAna, OpCode, scope(t, kCode, func(c *Code) { c.Uses = 2 }))
			e, _ := Parse(code)
			f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
			cancel := f.on(e.ID(), e.N, kAna, OpCodeCancel, CodeCancel{Code: e.ID()})
			var err error
			if how == "held" {
				err = f.log.Hold(cancel)
			} else {
				err = f.log.Merge(cancel)
			}
			if err != nil {
				t.Fatal(err)
			}
			if h, _ := f.log.Head(); h == id(t, cancel) {
				t.Fatal("setup: the cancel is on the chain")
			}
			f.stoppedFor(kCode, kNew, "ana-2", CodeCancelled)
		})
	}
}

// TestCodeMakerGone: a code enrols no one once its maker is no key of
// the log: its machine removed (on any branch), its admin key
// undelegated, the root rotated out, its person removed; the machines it
// enrolled before stay (CodeScope.tla NoUseAfterStop, Unmake; mutant
// maker-gone-ignored).
func TestCodeMakerGone(t *testing.T) {
	t.Parallel()
	rows := []struct {
		name  string
		maker crypto.Signer
		edit  func(*Code)
		gone  func(f *fx)
	}{
		{"its machine removed", kAna, nil, func(f *fx) { f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(f.t, kAna)}) }},
		{"its machine removed on another branch", kAna, nil, func(f *fx) {
			h, n := f.log.Head()
			f.must(kRoot, OpPersonAdd, PersonAdd{Email: "cy@example.com"})
			if err := f.log.Hold(f.on(h, n, kRoot, OpMachineRemove, MachineRemove{Key: kid(f.t, kAna)})); err != nil {
				f.t.Fatal(err)
			}
		}},
		{"its admin key undelegated", kAdmin, func(c *Code) { c.Person, c.Groups = "ad@example.com", []string{"db"} }, func(f *fx) {
			f.must(kRoot, OpUndelegate, Undelegate{Key: kid(f.t, kAdmin)})
		}},
		{"the root rotated out", kRoot, nil, func(f *fx) { f.must(kRec1, OpRotate, Rotate{Root: enc(f.t, kRoot2)}) }},
		{"its person removed", kRoot, func(c *Code) { c.Person = "bob@example.com" }, func(f *fx) {
			f.must(kRoot, OpPersonRemove, PersonRemove{Email: "bob@example.com"})
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			f := newOrg(t)
			f.must(r.maker, OpCode, scope(t, kCode, func(c *Code) {
				c.Uses = 2
				if r.edit != nil {
					r.edit(c)
				}
			}))
			f.must(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "first"})
			r.gone(f)
			f.stoppedFor(kCode, kNew, "second", CodeMakerGone)
			if r.name != "its person removed" && !admits(f, kAna2) {
				t.Fatal("the machine enrolled before the maker went is gone")
			}
		})
	}
}

// TestCodeListed: every machine a code enrolled names the code, and the
// state lists each code with its scope and its use (CodeScope.tla
// Listed; mutant code-unrecorded).
func TestCodeListed(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	c1 := id(t, f.must(kRoot, OpCode, scope(t, kCode, func(c *Code) { c.Names, c.Groups, c.Uses = []string{"ci-*"}, []string{"ci"}, 5 })))
	c2 := id(t, f.must(kAna, OpCode, scope(t, key(60), func(c *Code) { c.Names, c.May = []string{"ana-2"}, []string{MayEnrol} })))
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "ci-1"})
	f.must(kCode, OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "ci-2"})
	f.must(key(60), OpRedeem, Redeem{Key: enc(t, key(61)), Machine: "ana-2"})
	st := f.log.State()
	of := map[string][]string{}
	for _, m := range st.Machines {
		of[m.Code] = append(of[m.Code], m.Machine)
	}
	slices.Sort(of[c1])
	if !slices.Equal(of[c1], []string{"ci-1", "ci-2"}) || !slices.Equal(of[c2], []string{"ana-2"}) || len(of[""]) != 3 {
		t.Fatalf("machines by code %v", of)
	}
	cs := st.Codes()
	if len(cs) != 2 || cs[0].ID != c1 || cs[1].ID != c2 {
		t.Fatalf("codes %+v, want the two in the chain's order", cs)
	}
	root, ana := cs[0], cs[1]
	if !root.ByRoot || root.Maker != kid(t, kRoot) || root.Left() != 3 || !slices.Equal(root.Names, []string{"ci-*"}) || !slices.Equal(root.Groups, []string{"ci"}) || !root.Expires.Equal(t0.Add(7*24*time.Hour)) {
		t.Fatalf("the root's code reads %+v", root)
	}
	if ana.ByRoot || ana.Maker != kid(t, kAna) || ana.Left() != 0 || ana.Stopped != "" || !slices.Equal(ana.May, []string{MayEnrol}) || ana.Key != kid(t, key(60)) {
		t.Fatalf("ana's code reads %+v", ana)
	}
}
