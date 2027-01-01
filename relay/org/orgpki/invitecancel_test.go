// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// logInvite is email's invite on the roster and in the member log, as
// nfltr people invite makes it.
func logInvite(t *testing.T, s *signInOrg, o *logOrg, email string) string {
	t.Helper()
	return logInviteAs(t, s, o, email, RoleMember)
}

func logInviteAs(t *testing.T, s *signInOrg, o *logOrg, email, role string) string {
	t.Helper()
	inv := s.ownerInvite(t, email, role)
	ik, err := InviteKey(inv)
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpInvite, orglog.Invite{Key: encKey(t, ik.Public()), Email: email, Expires: t0.Add(InviteLife).Format(time.RFC3339), May: orglog.Powers()})
	return inv
}

// joins are the three ways a join entry reaches the issuer: a sign-in's, an
// enrolment's, and the entry alone.
var joins = map[string]func(t *testing.T, s *signInOrg, o *logOrg, inv, email string) error{
	"sign-in": func(t *testing.T, s *signInOrg, o *logOrg, inv, email string) error {
		d := newDevice(t)
		req := s.request(t, d, s.token(t, d, func(c map[string]any) { c["email"], c["sub"] = email, "sub-"+email }))
		if err := req.ProveInvite(inv); err != nil {
			t.Fatal(err)
		}
		req.Entry = joinOf(t, o, inv, d.ko.Public().(ed25519.PublicKey))
		_, _, err := s.iss.EnrolSignIn(context.Background(), req, s.now)
		return err
	},
	"enrolment": func(t *testing.T, s *signInOrg, o *logOrg, inv, _ string) error {
		k := newKey(t)
		_, _, err := s.iss.EnrolByLog(EnrolRequest{CSR: csr(t, k, "ana-1"), Entry: joinOf(t, o, inv, k.Public().(ed25519.PublicKey))}, s.now)
		return err
	},
	"entry": func(t *testing.T, s *signInOrg, o *logOrg, inv, _ string) error {
		_, err := s.iss.AppendLog(joinOf(t, o, inv, newKey(t).Public().(ed25519.PublicKey)), s.now)
		return err
	},
}

func joinOf(t *testing.T, o *logOrg, inv string, pub ed25519.PublicKey) []byte {
	t.Helper()
	ik, err := InviteKey(inv)
	if err != nil {
		t.Fatal(err)
	}
	return o.sign(t, ik, orglog.OpJoin, orglog.Join{Key: encKey(t, pub), Machine: "ana-1"})
}

// TestCancelledInviteEnrolsNoOneByTheLog: an invite cancelled on the roster
// is redeemed by no join entry, whichever way it comes, also when the
// member log holds no cancel (an nfltr from before wrote none), and one
// cancelled in the log alone neither (People.tla CancelledNeverRedeemed;
// OneShotUse.tla NoUseAfterCancel). An open one is redeemed with the
// person's sign-in alone (People.tla SignJoin).
func TestCancelledInviteEnrolsNoOneByTheLog(t *testing.T) {
	t.Parallel()
	const email = "ana@example.com"
	for way, join := range joins {
		s := newSignInOrg(t, "alice@example.com")
		o := logOrgOf(t, s.org)
		inv := logInvite(t, s, o, email)
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleCancel, Person: email}); err != nil {
			t.Fatal(err)
		}
		if err := join(t, s, o, inv, email); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: a join by an invite cancelled on the roster: %v, want refused", way, err)
		}
		line := joinOf(t, o, inv, newKey(t).Public().(ed25519.PublicKey))
		s.iss.mu.Lock()
		_, logged := s.iss.appendLog(line, s.now) // as EnrolSignIn's
		s.iss.mu.Unlock()
		if !errors.Is(logged, ErrInviteCancelled) {
			t.Errorf("%s: its entry reaches the log: %v, want refused", way, logged)
		}

		s = newSignInOrg(t, "alice@example.com")
		o = logOrgOf(t, s.org)
		inv = logInvite(t, s, o, email)
		o.must(t, o.root, orglog.OpCodeCancel, orglog.CodeCancel{Code: o.iss.MemberLogState().OpenInvites(email, t0)[0]})
		if err := join(t, s, o, inv, email); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: a join by an invite cancelled in the log: %v, want refused", way, err)
		}

		s = newSignInOrg(t, "alice@example.com")
		o = logOrgOf(t, s.org)
		err := join(t, s, o, logInvite(t, s, o, email), email)
		if way == "sign-in" && err != nil || way != "sign-in" && !errors.Is(err, ErrJoinNeedsSignIn) {
			t.Errorf("%s: a join by an open invite: %v; want it taken with the person's sign-in alone", way, err)
		}
		if way != "sign-in" && len(o.iss.MemberLogState().OpenInvites(email, t0)) != 1 {
			t.Errorf("%s: a refused join spent the invite", way)
		}
	}
}

// TestRestoreVoidsTheLogsInvites: an issuer restored from a backup takes no
// join by an invite its log held then: the lost issuer may have cancelled
// or redeemed it (CodeScope.tla Restore, for an invite).
func TestRestoreVoidsTheLogsInvites(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	invite := func(iss *Issuer, email string) ed25519.PrivateKey {
		t.Helper()
		ik := newKey(t)
		h := iss.LogHead()
		line, err := SignLogEntry(o.root, o.id, h.Head, h.N, orglog.OpInvite, orglog.Invite{Key: encKey(t, ik.Public()), Email: email, Expires: t0.Add(InviteLife).Format(time.RFC3339)}, t0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := iss.AppendLog(line, t0); err != nil {
			t.Fatal(err)
		}
		return ik
	}
	join := func(iss *Issuer, ik ed25519.PrivateKey, at time.Time) error {
		t.Helper()
		h := iss.LogHead()
		line, err := SignLogEntry(ik, o.id, h.Head, h.N, orglog.OpJoin, orglog.Join{Key: encKey(t, newKey(t).Public()), Machine: "ana-1"}, at)
		if err != nil {
			t.Fatal(err)
		}
		iss.mu.Lock()
		defer iss.mu.Unlock()
		_, err = iss.appendLog(line, at) // as EnrolSignIn's
		return err
	}
	ik := invite(o.iss, "ana@example.com")
	lines, kept := slices.Clone(o.lines), slices.Clone(o.kept) // the backup
	crl := o.published(t, t0)
	at := t0.Add(2 * time.Hour)
	n := o.reopen(t, &lines, &kept)
	pub := o.holds(t, crl)
	pub.Log = o.iss.MemberLog()
	if _, err := n.Restore(pub, at); err != nil {
		t.Fatal(err)
	}
	if err := join(n, ik, at); !errors.Is(err, ErrInviteVoid) {
		t.Fatalf("a join by an invite the log held at the restore: %v, want ErrInviteVoid", err)
	}
	if err := join(n, invite(n, "bo@example.com"), at); err != nil {
		t.Fatalf("a join by an invite made since the restore: %v", err)
	}
}
