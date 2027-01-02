// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

// The bindings of spec/proverif/codescope.pv the member log holds: a code
// entry is taken only under the root's key or a member's own entry
// (BIND:cs.maker), a member's only inside its own groups and powers
// (BIND:cs.within), and a redeem only under the code's key, for a name
// the code names (BIND:cs.redeem). Each row changes what a relay or the
// issuer can change in an honest entry and requires a refusal. The
// model's leaf binding is the issuer's (org/orgpki). `make spec-bindings`.

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"testing"
)

// csLater: the model's id whose row is the issuer's (org/orgpki
// TestCodeScopeLeafModelBindings; built from two strings, so client's
// TestEveryModelBindingHasARow does not take it for a row here).
var csLater = []string{"cs." + "leaf"}

var codeScopeBindings = map[string]func(t *testing.T){
	"cs.maker": func(t *testing.T) {
		honest := func(c *Code) { c.Groups = []string{"web"} }
		for name, by := range map[string]struct {
			setup func(f *fx)
			k     int
		}{
			"the issuer's key":        {nil, 5},
			"a key the log never saw": {nil, 70},
			"a one-shot key": {func(f *fx) {
				f.must(kRoot, OpCode, scope(f.t, key(71), nil))
			}, 71},
			"a removed machine": {func(f *fx) {
				f.must(kRoot, OpMachineRemove, MachineRemove{Key: kid(f.t, kAna)})
			}, 7},
		} {
			f := newOrg(t)
			if by.setup != nil {
				by.setup(f)
			}
			bad := f.sign(key(byte(by.k)), OpCode, scope(t, kCode, honest))
			if err := f.log.Append(bad, t0); !errors.Is(err, ErrAuthority) {
				t.Fatalf("a code entry under %s: %v, want ErrAuthority", name, err)
			}
			_ = f.log.Merge(bad)
			if _, ok := f.log.State().Code(kid(t, kCode)); ok {
				t.Fatalf("a code entry under %s is a code of the log", name)
			}
		}
		f := newOrg(t)
		f.must(kAna, OpCode, scope(t, kCode, honest)) // the member's own entry is the root's
		f.must(kRoot, OpCode, scope(t, key(72), honest))
	},
	"cs.within": func(t *testing.T) {
		for name, edit := range map[string]func(*Code){
			"a group the maker is not in":  func(c *Code) { c.Groups = []string{"db"} },
			"a power the maker lacks":      func(c *Code) { c.May = []string{MayAdmin} },
			"a person other than its own":  func(c *Code) { c.Person = "bob@example.com" },
			"a group beside one it is in":  func(c *Code) { c.Groups = []string{"web", "db"} },
			"a power beside one it holds":  func(c *Code) { c.May = []string{MayApprove, MayAdmin} },
			"enrol, which it holds itself": nil,
		} {
			f := newOrg(t)
			// ana-2 holds web, approve and enrol by ana's code.
			f.must(kAna, OpCode, scope(t, key(73), func(c *Code) { c.Groups, c.May = []string{"web"}, []string{MayApprove, MayEnrol} }))
			f.must(key(73), OpRedeem, Redeem{Key: enc(t, kAna2), Machine: "ana-2"})
			if edit == nil {
				f.must(kAna2, OpCode, scope(t, kCode, func(c *Code) { c.Groups, c.May = []string{"web"}, []string{MayApprove, MayEnrol} }))
				continue
			}
			f.refused(kAna2, OpCode, scope(t, kCode, edit))
			if _, ok := f.log.State().Code(kid(t, kCode)); ok {
				t.Fatalf("a code naming %s is a code of the log", name)
			}
		}
	},
	"cs.redeem": func(t *testing.T) {
		setup := func() *fx {
			f := newOrg(t)
			f.must(kRoot, OpCode, scope(t, kCode, func(c *Code) { c.Names, c.Groups = []string{"web-3"}, []string{"web"} }))
			f.must(kRoot, OpCode, scope(t, key(74), func(c *Code) { c.Names, c.Groups, c.May = []string{"db-1"}, []string{"db"}, []string{MayAdmin} }))
			return f
		}
		// The redeem under a key that is not the code's: a member's, the
		// issuer's, the root's.
		for _, k := range []byte{7, 5} {
			f := setup()
			f.refused(key(k), OpRedeem, Redeem{Key: enc(t, kNew), Machine: "web-3"})
		}
		f := setup()
		f.refused(kRoot, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "web-3"})
		// Under another code's key it is that code's redeem: held to that
		// code's names, and it gets that code's scope, not this one's.
		f.stoppedFor(key(74), kNew, "web-3", CodeName)
		f.stoppedFor(kCode, kNew, "db-1", CodeName)
		f.must(kCode, OpRedeem, Redeem{Key: enc(t, kNew), Machine: "web-3"})
		if m := machine(f, kNew); !slices.Equal(m.Groups, []string{"web"}) || len(m.May) != 0 {
			t.Fatalf("the machine is %+v, want the scope of the code that signed its redeem", m)
		}
	},
}

func TestCodeScopeModelBindings(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("../../spec/proverif/codescope.pv")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range regexp.MustCompile(`BIND:(cs\.[a-z0-9.]+)`).FindAllSubmatch(src, -1) {
		if id := string(m[1]); !slices.Contains(csLater, id) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	rows := slices.Sorted(func(yield func(string) bool) {
		for k := range codeScopeBindings {
			if !yield(k) {
				return
			}
		}
	})
	if !slices.Equal(ids, rows) {
		t.Fatalf("codescope.pv's cs.* ids (less the issuer's) %v, rows %v", ids, rows)
	}
	for id, row := range codeScopeBindings {
		t.Run(id, row)
	}
}
