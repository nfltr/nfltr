// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"errors"
	"testing"
)

// A machine code made before its person's removal certifies nothing after
// it, also while the member log does not hold the removal yet (nfltr people
// remove writes it there after the roster's, and may stop between the two):
// People.tla SignRedeem, Offboard, mutant code-outlives-offboard.
func TestCodeOfARemovedPersonCertifiesNothing(t *testing.T) {
	t.Parallel()
	const ana, bob = "ana@example.com", "bob@example.com"
	s := newSignInOrg(t, "alice@example.com")
	o := logOrgOf(t, s.org)
	for email, name := range map[string]string{ana: "ana-laptop", bob: "bob-laptop"} {
		if err := signInAs(t, s, o, logInvite(t, s, o, email), email, name, true); err != nil {
			t.Fatal(err)
		}
	}
	anas, bobs := o.code(t, ana, "web"), o.code(t, bob, "web")
	if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRemove, Person: ana}); err != nil {
		t.Fatal(err)
	}
	if c, _, err := o.redeem(t, anas, "ana-box"); !errors.Is(err, ErrRefused) || c != nil {
		t.Errorf("ana removed, and a code made for her before certifies a new machine: %v, want refused", err)
	}
	if _, _, err := o.redeem(t, bobs, "bob-box"); err != nil {
		t.Errorf("bob's code: %v", err)
	}
}
