// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

// joinedUnrecorded is email's join by the invite inv as an older issuer
// took one without its invite's proof: the member log holds the
// person, the roster an open invite.
func joinedUnrecorded(t *testing.T, s *signInOrg, o *logOrg, inv, email string) {
	t.Helper()
	pub := newKey(t).Public().(ed25519.PublicKey)
	line := joinOf(t, o, inv, pub)
	s.iss.mu.Lock()
	defer s.iss.mu.Unlock()
	if _, err := s.iss.appendLog(line, s.now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.iss.issueEntry(ActIssued, "ana-1", nil, "", Device{Person: email, App: "send"}, pub, "", "", s.now, func(e *Entry) { e.AuthUntil = s.now.Add(AuthLife) }); err != nil {
		t.Fatal(err)
	}
}

// Whoever joined without a row in the roster is removed as a member is, by an
// admin too, and the machine they joined with ends (People.tla NoOrphan). One
// invited as an admin only the owner removes, and an admin removes neither the
// owner nor somebody nobody let in.
func TestAPersonTheRosterMissesIsRemoved(t *testing.T) {
	t.Parallel()
	const bob = "bob@example.com"
	for name, c := range map[string]struct {
		role    string
		byAdmin bool
		taken   bool
	}{"a member, by an admin": {RoleMember, true, true}, "a member, by the owner": {RoleMember, false, true},
		"an admin, by an admin": {RoleAdmin, true, false}, "an admin, by the owner": {RoleAdmin, false, true}} {
		s := newSignInOrg(t, "alice@example.com")
		boss := s.join(t, "boss@example.com")
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: boss.email, Role: RoleAdmin}); err != nil {
			t.Fatal(err)
		}
		o := logOrgOf(t, s.org)
		joinedUnrecorded(t, s, o, logInviteAs(t, s, o, bob, c.role), bob)
		if s.roleOf(bob) != "" || s.iss.names["ana-1"].revoked {
			t.Fatal("setup: the roster holds the person, or the machine is not in")
		}
		var key, cert = crypto.Signer(s.root), []byte(nil)
		if c.byAdmin {
			key, cert = boss.key, boss.cert
		}
		r, err := s.actRemoval(t, key, cert, PeopleAct{Act: PeopleRemove, Person: bob})
		if (err == nil) != c.taken || err != nil && !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v, want taken %v", name, err, c.taken)
		}
		if s.iss.names["ana-1"].revoked != c.taken || c.taken && len(r.Filed) != 1 {
			t.Errorf("%s: the machine ended %v, want %v; filed %+v", name, s.iss.names["ana-1"].revoked, c.taken, r.Filed)
		}
		if c.byAdmin {
			for _, who := range []string{OwnerPerson(s.iss.OrgID()), "nobody@example.com"} {
				if err := s.act(t, key, cert, PeopleAct{Act: PeopleRemove, Person: who}); !errors.Is(err, ErrRefused) {
					t.Errorf("an admin removes %s: %v, want refused", who, err)
				}
			}
		}
		s.now = s.now.Add(time.Second)
	}
}
