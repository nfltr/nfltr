// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// signInAs is email's sign-in with a join entry as name by the invite inv,
// proved in the request too when proved.
func signInAs(t *testing.T, s *signInOrg, o *logOrg, inv, email, name string, proved bool) error {
	t.Helper()
	d := newDevice(t)
	req := s.request(t, d, s.token(t, d, func(c map[string]any) { c["email"], c["sub"] = email, "sub-"+email }))
	if proved {
		if err := req.ProveInvite(inv); err != nil {
			t.Fatal(err)
		}
	}
	ik, err := InviteKey(inv)
	if err != nil {
		t.Fatal(err)
	}
	req.Entry = o.sign(t, ik, orglog.OpJoin, orglog.Join{Key: encKey(t, d.ko.Public().(ed25519.PublicKey)), Machine: name})
	_, _, err = s.iss.EnrolSignIn(context.Background(), req, s.now)
	return err
}

// A join entry with no proof of the invite in its request (its sender's
// client, or the relay that carries it, left it out) enrols no one: the
// roster would not hold the person, so a removal would only void their
// invite and leave the machine (People.tla AppendJoin: a join makes the
// person active and the invite used).
func TestAJoinTheRosterDoesNotHoldIsRefused(t *testing.T) {
	t.Parallel()
	const bob = "bob@example.com"
	s := newSignInOrg(t, "alice@example.com")
	o := logOrgOf(t, s.org)
	inv := logInvite(t, s, o, bob)
	if err := signInAs(t, s, o, inv, bob, "bob-laptop", false); !errors.Is(err, ErrRefused) {
		t.Errorf("a join with no proof of its invite: %v, want refused; the roster has %+v", err, s.iss.People())
	}
	if len(o.iss.MemberLogState().OpenInvites(bob, t0)) != 1 {
		t.Error("the refused join spent the invite")
	}
	if err := signInAs(t, s, o, inv, bob, "bob-laptop", true); err != nil {
		t.Fatalf("the honest join: %v", err)
	}
	if !slices.ContainsFunc(s.iss.People(), func(p Person) bool { return p.Email == bob && p.Role == RoleMember }) {
		t.Errorf("the roster %+v, want bob", s.iss.People())
	}
}

// A join under a name the issuer revoked is refused before its entry is
// appended, as a redeem is (TestRedeemUnderARevokedNameRefused): a revoked
// name is never certified again, and the invite joins under another.
func TestJoinUnderARevokedNameRefused(t *testing.T) {
	t.Parallel()
	const ana, bob = "ana@example.com", "bob@example.com"
	s := newSignInOrg(t, "alice@example.com")
	o := logOrgOf(t, s.org)
	if err := signInAs(t, s, o, logInvite(t, s, o, ana), ana, "laptop", true); err != nil {
		t.Fatal(err)
	}
	for k, m := range o.iss.MemberLogState().Machines {
		if m.Machine == "laptop" {
			o.must(t, o.root, orglog.OpMachineRemove, orglog.MachineRemove{Key: k})
		}
	}
	inv := logInvite(t, s, o, bob)
	if err := signInAs(t, s, o, inv, bob, "laptop", true); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "new name") {
		t.Errorf("a join as the revoked laptop: %v, want refused naming a new name", err)
	}
	if err := signInAs(t, s, o, inv, bob, "laptop-2", true); err != nil {
		t.Errorf("the same invite under a new name: %v", err)
	}
}
