// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// joinAs is email's join by an invite as the machine name it picks.
func (s *signInOrg) joinAs(t *testing.T, o *logOrg, email, name string) error {
	t.Helper()
	inv := s.ownerInvite(t, email, RoleMember)
	ik, err := InviteKey(inv)
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpInvite, orglog.Invite{Key: encKey(t, ik.Public()), Email: email, Expires: t0.Add(time.Hour).Format(time.RFC3339)})
	d := newDevice(t)
	req := s.request(t, d, s.token(t, d, func(c map[string]any) { c["email"], c["sub"] = email, "sub-"+email }))
	if err := req.ProveInvite(inv); err != nil {
		t.Fatal(err)
	}
	req.Entry = o.sign(t, ik, orglog.OpJoin, orglog.Join{Key: encKey(t, d.ko.Public()), Machine: name})
	_, _, err = s.iss.EnrolSignIn(context.Background(), req, s.now)
	return err
}

// A name the organisation keeps for a machine still to come (an open code's,
// or a place with approvers) is not an invited person's to take: nfltr join
// asks for no such name, and the issuer gives none to a client that does.
func TestAnInvitedMachineTakesNoNameKeptForAnother(t *testing.T) {
	t.Parallel()
	s := newSignInOrg(t, "alice@example.com")
	o := logOrgOf(t, s.org)
	code := o.scoped(t, s.iss, t0, func(c *orglog.Code) { c.Names = []string{"db-1"} })
	o.must(t, o.root, orglog.OpApprovers, orglog.Approvers{Service: "ssh", Place: "machine:nas", Persons: []string{OwnerPerson(s.iss.OrgID())}})
	for name, kept := range map[string]bool{"db-1": true, "nas": true, "ana-laptop": false} {
		if err := s.joinAs(t, o, name+"@example.com", name); errors.Is(err, ErrRefused) != kept || !kept && err != nil {
			t.Errorf("an invited person's machine asks to be %s: %v, want refused %v", name, err, kept)
		}
	}
	if _, _, err := o.join(t, s.iss, code, newKey(t), "db-1", t0); err != nil {
		t.Errorf("the machine the code names: %v", err)
	}
}

// allow has the issuer hold the root's access policy of rules.
func (s *signInOrg) allow(t *testing.T, o *logOrg, rules ...orgid.Rule) {
	t.Helper()
	sp, err := SignPolicy(o.root, orgid.Policy{OrgID: s.iss.OrgID(), Number: 1, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.iss.TakePolicy(sp, s.now); err != nil {
		t.Fatal(err)
	}
}

// An access rule may name a machine still to come (nfltr access allow
// machine:NAME ...), as who or as where: no invited person's machine gets the
// name, the refusal says how one does, the invite is still good for another
// name, and a code for the name joins the machine.
func TestAnInvitedMachineTakesNoNameARuleGivesAccess(t *testing.T) {
	t.Parallel()
	s := newSignInOrg(t, "alice@example.com")
	o := logOrgOf(t, s.org)
	s.allow(t, o, orgid.Rule{Who: "machine:backup", Where: "group:db", Service: "pg"}, orgid.Rule{Who: "group:db", Where: "machine:vault", Service: "pg"})
	for _, name := range []string{"backup", "vault"} {
		email := name + "@example.com"
		inv := logInvite(t, s, o, email)
		head, n := o.head()
		err := signInAs(t, s, o, inv, email, name, true)
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "an access rule names it") || !strings.Contains(err.Error(), "ask an admin for a code for this one (nfltr machines add "+name+")") {
			t.Errorf("an invited person's machine asks to be %s, which a rule names: %v", name, err)
		}
		if h, m := o.head(); h != head || m != n {
			t.Errorf("%s: the refused join was appended", name)
		}
		if err := signInAs(t, s, o, inv, email, name+"-2", true); err != nil {
			t.Errorf("the same invite as %s-2: %v", name, err)
		}
		code := o.scoped(t, s.iss, t0, func(c *orglog.Code) { c.Names = []string{name} })
		if _, _, err := o.join(t, s.iss, code, newKey(t), name, t0); err != nil {
			t.Errorf("a code for %s: %v", name, err)
		}
	}
}

// A member who pairs a computer with a phone picks its name too.
func TestAPairedMachineTakesNoNameKeptForAnother(t *testing.T) {
	t.Parallel()
	const ana = "ana@example.com"
	s := newSignInOrg(t, "alice@example.com")
	o := logOrgOf(t, s.org)
	o.scoped(t, s.iss, t0, func(c *orglog.Code) { c.Names = []string{"db-1"} })
	s.allow(t, o, orgid.Rule{Who: "machine:backup", Where: "group:db", Service: "pg"})
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: ana})
	phone, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o.must(t, o.root, orglog.OpApproverKey, orglog.ApproverKey{Key: encKey(t, phone.Public()), Person: ana, Scope: []string{"machine:x/web"}})
	act := orglog.PairAct{Org: o.id, Person: ana, Key: encKey(t, newKey(t).Public()), Sid: "AAAAAAAAAAAAAAAAAAAAAA", Exp: t0.Add(orglog.PairLife).Format(time.RFC3339)}
	sig, err := orglog.SignPairAct(phone, act)
	if err != nil {
		t.Fatal(err)
	}
	pair := func(name string) (LogAnswer, error) {
		return s.iss.AppendLog(o.sign(t, o.root, orglog.OpPair, orglog.Pair{Act: act, Machine: name, Approver: keyID(t, phone.Public()), Sig: sig}), t0)
	}
	for name, why := range map[string]string{"db-1": "an open code names it", "backup": "an access rule names it"} {
		if a, err := pair(name); !errors.Is(err, ErrRefused) || a.Appended || a.Kept != name || !strings.Contains(err.Error(), why) {
			t.Errorf("a phone pairs a computer as %s: %v %+v, want refused: %s", name, err, a, why)
		}
	}
	if a, err := pair("ana-mac"); err != nil || !a.Appended {
		t.Errorf("the same act as ana-mac: %v", err)
	}
}
