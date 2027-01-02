// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orglog

import (
	"crypto"
	"errors"
	"testing"
)

// A log tied to a root (TrustRoot) is used only while that root is a root
// of its chain: tied to the root a rotation names, a chain without the
// rotate entry admits nothing and supports no checkpoint, the old root's
// or an admin's; with the entry it is used again, and the old root's
// checkpoint is refused as before. A chain ahead of its holder's root
// (the rotate held, the old root still trusted) is used (relay
// spec/rootheld RotationTied; mutant trust-any-root).
func TestTrustRootTiesTheChainToItsHoldersRoot(t *testing.T) {
	t.Parallel()
	f := newOrg(t)
	before := NewCheckpoint(f.log, nil, Numbers{}, t0)
	if len(f.log.State().Machines) == 0 || cpCheck(f.log, cpLine(t, kRoot, before)) != nil {
		t.Fatal("the log untied admits no machine, or refuses its root's checkpoint")
	}
	f.log.TrustRoot(kid(t, kRoot))
	if len(f.log.State().Machines) == 0 || cpCheck(f.log, cpLine(t, kRoot, before)) != nil {
		t.Fatal("the log tied to its own root admits no machine, or refuses its root's checkpoint")
	}

	f.log.TrustRoot(kid(t, kRoot2)) // the new root's certificate, before the rotate entry
	if st := f.log.State(); st.Root != "" || len(st.Machines) != 0 || len(st.Admins) != 0 || len(st.Persons) != 0 {
		t.Fatalf("a chain without the rotate to the trusted root is used: root %q, %d machines", st.Root, len(st.Machines))
	}
	for name, signer := range map[string]crypto.Signer{"root": kRoot, "admin": kAdmin} {
		if err := cpCheck(f.log, cpLine(t, signer, before)); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("the old %s's checkpoint of a chain without the rotate: %v", name, err)
		}
	}
	f.must(kRoot, OpPersonAdd, PersonAdd{Email: "late@example.com"}) // held and sequenced, as before; it counts for nothing
	if len(f.log.State().Persons) != 0 {
		t.Fatal("the old root's entry after the new root is trusted is used")
	}

	f.must(kRec1, OpRotate, Rotate{Root: enc(t, kRoot2)})
	if st := f.log.State(); st.Root != kid(t, kRoot2) || len(st.Machines) == 0 {
		t.Fatalf("the chain with the rotate is not used: root %q, %d machines", st.Root, len(st.Machines))
	}
	after := NewCheckpoint(f.log, nil, Numbers{}, t0)
	if err := cpCheck(f.log, cpLine(t, kRoot2, after)); err != nil {
		t.Fatalf("the new root's checkpoint: %v", err)
	}
	if err := cpCheck(f.log, cpLine(t, kRoot, after)); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("the old root's checkpoint after the rotate: %v", err)
	}
	if err := cpCheck(f.log, cpLine(t, kRoot, before)); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("the old root's checkpoint of the head before the rotate: %v", err)
	}

	f.log.TrustRoot(kid(t, kRoot)) // a holder whose certificate is behind its log
	if len(f.log.State().Machines) == 0 {
		t.Fatal("a chain ahead of its holder's root is not used")
	}
}
