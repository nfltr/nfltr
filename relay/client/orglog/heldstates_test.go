// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import "testing"

// HeldStates is each branch's end, a peer's entries included, less every
// removal held on any branch, whatever root the log is tied to; State
// stays the sequenced chain's.
func TestHeldStatesAreEveryBranchsEnd(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	ends := func() (n int, carol, bob bool) {
		for st := range f.log.HeldStates() {
			n++
			_, c := st.Persons["carol@example.com"]
			_, b := st.Admits(kid(t, kBob))
			carol, bob = carol || c, bob || b
		}
		return n, carol, bob
	}
	if n, carol, bob := ends(); n != 1 || carol || !bob {
		t.Fatalf("one chain: %d ends, carol %v, bob's machine %v", n, carol, bob)
	}
	h, n := f.log.Head()
	if err := f.log.Hold(
		f.on(h, n, kRoot, OpPersonAdd, PersonAdd{Email: "carol@example.com"}),
		f.on(h, n, kRoot, OpMachineRemove, MachineRemove{Key: kid(t, kBob)}),
		f.on(h, n, kBob, OpPersonAdd, PersonAdd{Email: "mallory@example.com"}), // not bob's to sign
	); err != nil {
		t.Fatal(err)
	}
	f.log.TrustRoot(kid(t, kRoot2))
	if n, carol, bob := ends(); n != 2 || !carol || bob {
		t.Fatalf("two branches held from a peer: %d ends, carol %v, bob's removed machine %v", n, carol, bob)
	}
	f.log.TrustRoot("")
	if _, ok := f.log.State().Persons["carol@example.com"]; ok {
		t.Fatal("State counts a peer's entry")
	}
}
