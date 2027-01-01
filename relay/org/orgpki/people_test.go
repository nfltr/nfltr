// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

// The people layer (people.go; spec/people/People.tla, spec/proverif/people.pv):
// each test names the property it enforces and the planted bug in
// testdata/mutants.txt that makes it fail.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// ownerInvite is the owner's (the root's) invite of email as role.
func (s *signInOrg) ownerInvite(t *testing.T, email, role string) string {
	t.Helper()
	invite, key, err := NewInvite(s.iss.OrgID())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleInvite, Person: email, Role: role, InviteKey: key}); err != nil {
		t.Fatalf("the owner's invite of %s: %v", email, err)
	}
	return invite
}

// act signs a (by the root when cert is nil, else by key, cert's) and
// applies it.
func (s *signInOrg) act(t *testing.T, key crypto.Signer, cert []byte, a PeopleAct) error {
	t.Helper()
	_, err := s.actRemoval(t, key, cert, a)
	return err
}

func (s *signInOrg) actRemoval(t *testing.T, key crypto.Signer, cert []byte, a PeopleAct) (Removal, error) {
	t.Helper()
	if a.OrgID == "" {
		a.OrgID = s.iss.OrgID()
	}
	if a.Head == "" {
		a.Head = s.iss.Head()
	}
	r, err := SignPeople(a, key, cert, s.now)
	if err != nil {
		t.Fatal(err)
	}
	return s.iss.ApplyPeople(r, s.now)
}

// person is a joined person's first device: its certificate and key.
type person struct {
	email string
	cert  []byte
	key   crypto.Signer
}

// join signs a new device of email in with the invite s holds for it.
func (s *signInOrg) join(t *testing.T, email string) person {
	t.Helper()
	d := newDevice(t)
	der, err := s.enrol(t, d, func(c map[string]any) { c["email"], c["sub"] = email, "sub-"+email })
	if err != nil {
		t.Fatalf("%s's join: %v", email, err)
	}
	return person{email, der, d.ko}
}

// adminInvite is admin a's invite of email as role.
func (s *signInOrg) adminInvite(t *testing.T, a person, email, role string) (string, error) {
	t.Helper()
	invite, key, err := NewInvite(s.iss.OrgID())
	if err != nil {
		t.Fatal(err)
	}
	return invite, s.act(t, a.key, a.cert, PeopleAct{Act: PeopleInvite, Person: email, Role: role, InviteKey: key})
}

func (s *signInOrg) roleOf(email string) string {
	for _, p := range s.iss.People() {
		if p.Email == email && !p.Removed {
			return p.Role
		}
	}
	return ""
}

// People.tla Join, JoinNeedsInvite (mutants idp-alone-enrols,
// invite-unproved; people.pv no-invite, invite-in-clear): a sign-in
// enrols a new person only by an open invite for the token's email,
// proved over the request's keys, once, within InviteLife, with the
// invite's role; the roster survives a replay of the log.
func TestInviteJoinsAPerson(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	d := newDevice(t)
	noInvite := s.request(t, d, s.token(t, d, nil))
	if _, _, err := s.iss.EnrolSignIn(context.Background(), noInvite, s.now); !errors.Is(err, ErrRefused) {
		t.Fatalf("a sign-in alone: %v, want refused", err)
	}
	invite := s.ownerInvite(t, "alice@example.com", RoleAdmin)
	if s.roleOf("alice@example.com") != "" {
		t.Fatal("an invite put alice in the roster")
	}
	s.now = t0.Add(InviteLife)
	expired := s.request(t, d, s.token(t, d, nil))
	if err := expired.ProveInvite(invite); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.iss.EnrolSignIn(context.Background(), expired, s.now); !errors.Is(err, ErrRefused) {
		t.Fatalf("an invite past InviteLife: %v, want refused", err)
	}
	s.now = t0.Add(time.Hour)
	ok := s.request(t, d, s.token(t, d, nil))
	if err := ok.ProveInvite(invite); err != nil {
		t.Fatal(err)
	}
	der, _, err := s.iss.EnrolSignIn(context.Background(), ok, s.now)
	if err != nil {
		t.Fatal(err)
	}
	if c := parse(t, der); !slices.Equal(c.EmailAddresses, []string{"alice@example.com"}) {
		t.Fatalf("certificate for %v", c.EmailAddresses)
	}
	if r := s.roleOf("alice@example.com"); r != RoleAdmin {
		t.Fatalf("alice's role %q, want the invite's admin", r)
	}
	d2 := newDevice(t)
	again := s.request(t, d2, s.token(t, d2, nil))
	if err := again.ProveInvite(invite); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.iss.EnrolSignIn(context.Background(), again, s.now); !errors.Is(err, ErrRefused) {
		t.Fatalf("the invite redeemed twice: %v, want refused", err)
	}
	re, err := Open(s.lines, s.iss.key, s.sink)
	if err != nil {
		t.Fatal(err)
	}
	if ps := re.People(); len(ps) != 1 || ps[0] != (Person{Email: "alice@example.com", Role: RoleAdmin}) {
		t.Fatalf("roster after replay %+v", ps)
	}
}

// An address at a member's mail domain is no way in: without an invite of
// its own a sign-in enrols nobody, and the member's invite is not its own
// (mutants idp-alone-enrols-domain, invite-any-person-domain).
func TestASharedMailDomainJoinsNobody(t *testing.T) {
	t.Parallel()
	s := newSignInOrg(t, "alice@example.com")
	s.join(t, "alice@example.com")
	s.inviteOf(t, "carol@example.com") // open: not yet redeemed
	for name, invite := range map[string]string{"no invite": "", "the invite of another at the domain": s.invites["carol@example.com"]} {
		d := newDevice(t)
		req := s.request(t, d, s.token(t, d, func(c map[string]any) { c["email"], c["sub"] = "bob@example.com", "sub-bob" }))
		if invite != "" {
			if err := req.ProveInvite(invite); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := s.iss.EnrolSignIn(context.Background(), req, s.now); !errors.Is(err, ErrRefused) {
			t.Errorf("bob@example.com with %s: %v, want refused", name, err)
		}
	}
	if r := s.roleOf("bob@example.com"); r != "" {
		t.Errorf("bob@example.com is in the roster as %s", r)
	}
}

// People.tla AuthorizedActs, AdminsByOwner (mutants admin-invites-admin,
// admin-changes-role, admin-offboards-admin, no-role-check; people.pv
// queries 3-6 and the re-invite finding): the owner invites any role,
// sets roles and removes anyone; an admin invites and removes members
// only; a member does neither; an invite is for a new person only.
func TestRolesDecideWhoActs(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	s.invites["carol@example.com"] = s.ownerInvite(t, "carol@example.com", RoleAdmin)
	carol := s.join(t, "carol@example.com")
	var err error
	if s.invites["dan@example.com"], err = s.adminInvite(t, carol, "dan@example.com", RoleMember); err != nil {
		t.Fatalf("an admin's invite of a member: %v", err)
	}
	dan := s.join(t, "dan@example.com")
	if _, err := s.adminInvite(t, carol, "eve@example.com", RoleAdmin); !errors.Is(err, ErrRefused) {
		t.Fatalf("an admin's invite of an admin: %v, want refused", err)
	}
	if _, err := s.adminInvite(t, dan, "eve@example.com", RoleMember); !errors.Is(err, ErrRefused) {
		t.Fatalf("a member's invite: %v, want refused", err)
	}
	if _, err := s.adminInvite(t, carol, "dan@example.com", RoleMember); !errors.Is(err, ErrRefused) {
		t.Fatalf("a re-invite of a person in the roster: %v, want refused", err)
	}
	if err := s.act(t, carol.key, carol.cert, PeopleAct{Act: PeopleRole, Person: "dan@example.com", Role: RoleAdmin}); !errors.Is(err, ErrRefused) {
		t.Fatalf("an admin's role change: %v, want refused", err)
	}
	if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: "dan@example.com", Role: RoleAdmin}); err != nil {
		t.Fatalf("the owner's role change: %v", err)
	}
	if err := s.act(t, carol.key, carol.cert, PeopleAct{Act: PeopleRemove, Person: "dan@example.com"}); !errors.Is(err, ErrRefused) {
		t.Fatalf("an admin's removal of an admin: %v, want refused", err)
	}
	if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: "dan@example.com", Role: RoleMember}); err != nil {
		t.Fatal(err)
	}
	if err := s.act(t, carol.key, carol.cert, PeopleAct{Act: PeopleRemove, Person: "dan@example.com"}); err != nil {
		t.Fatalf("an admin's removal of a member: %v", err)
	}
	// carol demoted: her next request is a member's, at once.
	if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: "carol@example.com", Role: RoleMember}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.adminInvite(t, carol, "eve@example.com", RoleMember); !errors.Is(err, ErrRefused) {
		t.Fatalf("a demoted admin's invite: %v, want refused", err)
	}
	var acts []string
	for _, l := range s.lines {
		if e := entryOf(t, l); e.Act == ActInvite || e.Act == ActRole || e.Act == ActRevoked {
			acts = append(acts, e.Act+":"+e.ActorRole+":"+e.Person+":"+e.Role)
		}
	}
	want := []string{"invite:owner:carol@example.com:admin", "invite:admin:dan@example.com:member", "role:owner:dan@example.com:admin",
		"role:owner:dan@example.com:member", "revoked:admin:dan@example.com:member", "role:owner:carol@example.com:member"}
	if !slices.Equal(acts, want) {
		t.Fatalf("the log's people acts\n%v\nwant\n%v", acts, want)
	}
}

// People.tla Offboard, NoOrphan, ReachBound (mutants
// offboard-misses-machine, relay-not-filed, code-outlives-offboard):
// removing a person lists every machine of theirs (a sign-in's and a
// code's) with its relay machine id in the one log line, puts each
// certificate in the next CRL, refuses their renewals, sign-ins, a code
// made before the removal and new codes.
func TestRemovalFilesEveryMachine(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	ana := s.join(t, "ana@example.com")
	mac, mk := s.codeDeviceAt(t, "ana-mac", "ana@example.com", "m-anamac")
	early, err := s.iss.MakeDeviceToken("ana-phone", []string{"web"}, "", Device{Person: "ana@example.com", App: "send"}, time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.actRemoval(t, s.root, nil, PeopleAct{Act: PeopleRemove, Person: "ana@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Filed{{Name: "ana-mac", MachineID: "m-anamac"}, {Name: parse(t, ana.cert).Subject.CommonName}}
	if r.Person != "ana@example.com" || !slices.Equal(r.Filed, want) {
		t.Fatalf("removal %+v, want %v", r, want)
	}
	if e := entryOf(t, s.lines[len(s.lines)-1]); e.Act != ActRevoked || !slices.Equal(e.Filed, want) {
		t.Fatalf("the removal's log line %+v", e)
	}
	der, err := s.iss.CRL(s.now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if crl.Number.Int64() != r.CRL { // the CRL a hosted removal waits for the stamp of (HostedRemove.tla RemoveReturns)
		t.Errorf("the removal names CRL %d, the next CRL is %s", r.CRL, crl.Number)
	}
	for _, c := range [][]byte{ana.cert, mac} {
		sn := parse(t, c).SerialNumber
		if !slices.ContainsFunc(crl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(sn) == 0 }) {
			t.Errorf("%s not in the CRL", parse(t, c).Subject.CommonName)
		}
	}
	if _, _, _, err := renewDaily(t, s.org, mac, mk, t0, t0.Add(time.Hour)); !errors.Is(err, ErrRefused) {
		t.Errorf("a removed person's renewal: %v, want refused", err)
	}
	req, err := NewEnrolRequest(early, csrOf(t, newKey(t), "ana-phone"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.iss.Enrol(req, t0); !errors.Is(err, ErrRefused) {
		t.Errorf("a code made before the removal: %v, want refused", err)
	}
	if _, err := s.iss.MakeDeviceToken("ana-2", []string{"web"}, "", Device{Person: "ana@example.com", App: "send"}, time.Hour, t0); err == nil {
		t.Error("a new code for a removed person")
	}
	if _, err := s.actRemoval(t, s.root, nil, PeopleAct{Act: PeopleRemove, Person: "ana@example.com"}); !errors.Is(err, ErrRefused) {
		t.Errorf("a removal again: %v, want refused", err)
	}
	re, err := Open(s.lines, s.iss.key, s.sink)
	if err != nil {
		t.Fatal(err)
	}
	if ps := re.People(); len(ps) != 1 || !ps[0].Removed {
		t.Fatalf("roster after replay %+v", ps)
	}
}

// codeDeviceAt enrols name for person by the owner's code with a relay
// machine id.
func (s *signInOrg) codeDeviceAt(t *testing.T, name, person, machineID string) ([]byte, crypto.Signer) {
	t.Helper()
	k := newKey(t)
	tok, err := s.iss.MakeDeviceToken(name, []string{"web"}, machineID, Device{Person: person, App: "send"}, time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	req, err := NewEnrolRequest(tok, csrOf(t, k, name))
	if err != nil {
		t.Fatal(err)
	}
	der, err := s.iss.Enrol(req, t0)
	if err != nil {
		t.Fatal(err)
	}
	return der, k
}

// People.tla Invite, AppendJoin (mutants rejoin-takes-invite-role,
// reinvite-with-machine): a person none of whose machines is live (the only
// one revoked, or expired) is invited again under the same address and
// joins as the person they are: the role is the roster's, never the
// invite's, whatever became of it in between; one with a live machine, a
// removed one and another role than theirs are refused.
func TestAPersonWithNoMachineLeftComesBack(t *testing.T) {
	t.Parallel()
	const ana = "ana@example.com"
	invite := func(s *signInOrg, role string) error {
		in, key, err := NewInvite(s.iss.OrgID())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleInvite, Person: ana, Role: role, InviteKey: key}); err != nil {
			return err
		}
		s.invites[ana] = in
		return nil
	}
	refused := func(t *testing.T, err error, want string) {
		t.Helper()
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v, want refused saying %q", err, want)
		}
	}
	revoked := func(t *testing.T, role string) (*signInOrg, string) {
		t.Helper()
		s := newSignInOrg(t, "alice@example.com")
		s.invites[ana] = s.ownerInvite(t, ana, role)
		name := parse(t, s.join(t, ana).cert).Subject.CommonName
		refused(t, invite(s, role), "nfltr machines revoke "+name)
		if err := s.iss.Revoke(name, s.now); err != nil {
			t.Fatal(err)
		}
		return s, name
	}
	back := func(t *testing.T, s *signInOrg, role string) {
		t.Helper()
		p := s.join(t, ana)
		if got := s.roleOf(ana); got != role {
			t.Fatalf("back as %q, want %s", got, role)
		}
		if e := entryOf(t, s.lines[len(s.lines)-1]); e.Person != ana || e.Role != role {
			t.Fatalf("the join's line %+v, want %s as %s", e, ana, role)
		}
		if c := parse(t, p.cert); !slices.Equal(c.EmailAddresses, []string{ana}) {
			t.Fatalf("the new certificate is %v's", c.EmailAddresses)
		}
		re, err := Open(s.lines, s.iss.key, s.sink)
		if err != nil {
			t.Fatal(err)
		}
		if ps := re.People(); len(ps) != 1 || ps[0].Role != role || ps[0].Removed {
			t.Fatalf("roster after replay %+v", ps)
		}
	}
	t.Run("revoked", func(t *testing.T) {
		s, _ := revoked(t, RoleMember)
		if err := invite(s, RoleMember); err != nil {
			t.Fatal(err)
		}
		back(t, s, RoleMember)
		refused(t, invite(s, RoleMember), "is in the organisation already")
	})
	t.Run("expired", func(t *testing.T) {
		s := newSignInOrg(t, ana)
		p := s.join(t, ana)
		s.now = parse(t, p.cert).NotAfter.Add(RenewGrace - time.Second)
		refused(t, invite(s, RoleMember), "is in the organisation already") // it renews by itself
		s.now = s.now.Add(time.Second)
		if err := s.iss.RenewIssuer(s.root, s.groups, s.now); err != nil {
			t.Fatal(err)
		}
		if err := invite(s, RoleMember); err != nil {
			t.Fatal(err)
		}
		back(t, s, RoleMember)
	})
	t.Run("another role", func(t *testing.T) {
		s, _ := revoked(t, RoleMember)
		refused(t, invite(s, RoleAdmin), "nfltr people set "+ana+" admin changes it")
		s, _ = revoked(t, RoleAdmin)
		refused(t, invite(s, RoleMember), "is admin")
	})
	t.Run("demoted after the invite", func(t *testing.T) {
		s, _ := revoked(t, RoleAdmin)
		if err := invite(s, RoleAdmin); err != nil {
			t.Fatal(err)
		}
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: ana, Role: RoleMember}); err != nil {
			t.Fatal(err)
		}
		back(t, s, RoleMember)
	})
	t.Run("removed after the invite", func(t *testing.T) {
		s, _ := revoked(t, RoleMember)
		if err := invite(s, RoleMember); err != nil {
			t.Fatal(err)
		}
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRemove, Person: ana}); err != nil {
			t.Fatal(err)
		}
		_, err := s.enrol(t, newDevice(t), func(c map[string]any) { c["email"], c["sub"] = ana, "sub-"+ana })
		refused(t, err, "revoked")
		refused(t, invite(s, RoleMember), "was removed")
	})
	t.Run("a machine by a code after the invite", func(t *testing.T) {
		s, _ := revoked(t, RoleMember)
		if err := invite(s, RoleMember); err != nil {
			t.Fatal(err)
		}
		s.codeDeviceAt(t, "ana-mac", ana, "m-anamac")
		_, err := s.enrol(t, newDevice(t), func(c map[string]any) { c["email"], c["sub"] = ana, "sub-"+ana })
		refused(t, err, "is in the organisation already")
	})
	t.Run("an admin invites a member back, not an admin", func(t *testing.T) {
		s, _ := revoked(t, RoleMember)
		s.invites["carol@example.com"] = s.ownerInvite(t, "carol@example.com", RoleAdmin)
		carol := s.join(t, "carol@example.com")
		if _, err := s.adminInvite(t, carol, ana, RoleMember); err != nil {
			t.Fatal(err)
		}
		if err := s.act(t, carol.key, carol.cert, PeopleAct{Act: PeopleCancel, Person: ana}); err != nil {
			t.Fatal(err)
		}
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: ana, Role: RoleAdmin}); err != nil {
			t.Fatal(err)
		}
		_, err := s.adminInvite(t, carol, ana, RoleAdmin)
		refused(t, err, "may not invite an admin")
		_, err = s.adminInvite(t, carol, ana, RoleMember)
		refused(t, err, "is admin")
	})
}

// people.pv's bindings (BIND:people.*): each row changes one field a relay
// (or an insider) controls in an honest message and requires a refusal.
// `make spec-bindings`.
var peopleBindings = map[string]func(t *testing.T){
	// The issuer certifies a sign-in only with an open invite for the
	// token's person, proved over the request's keys (mutants
	// invite-unproved, idp-alone-enrols).
	"people.invite": func(t *testing.T) {
		s := newSignInOrg(t, "ana@example.com")
		invite := s.ownerInvite(t, "ana@example.com", RoleMember)
		_ = s.ownerInvite(t, "bob@example.com", RoleMember)
		d := newDevice(t)
		honest := func() SignInRequest {
			r := s.request(t, d, s.token(t, d, nil))
			if err := r.ProveInvite(invite); err != nil {
				t.Fatal(err)
			}
			return r
		}
		for what, edit := range map[string]func(*SignInRequest){
			"no proof":              func(r *SignInRequest) { r.Invite = nil },
			"proof over other keys": func(r *SignInRequest) { r.CSR = csrOf(t, newKey(t), "x") },
			"proof by another key":  func(r *SignInRequest) { r.Invite.Sig = slices.Clone(r.Invite.Sig); r.Invite.Sig[0] ^= 1 },
			"another org's proof": func(r *SignInRequest) {
				_, k, _ := parseInvite(invite)
				r.Invite.Sig = signJoin(k, "o-aaaaaaaaaaaaaaaaaaaaaaaaaa", r)
			},
		} {
			r := honest()
			edit(&r)
			if _, _, err := s.iss.EnrolSignIn(context.Background(), r, s.now); !errors.Is(err, ErrRefused) {
				t.Errorf("%s: %v, want refused", what, err)
			}
		}
		bob := s.request(t, d, s.token(t, d, func(c map[string]any) { c["email"] = "bob@example.com" }))
		if err := bob.ProveInvite(invite); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.iss.EnrolSignIn(context.Background(), bob, s.now); !errors.Is(err, ErrRefused) {
			t.Errorf("ana's invite with bob's sign-in: %v, want refused", err)
		}
		if _, _, err := s.iss.EnrolSignIn(context.Background(), honest(), s.now); err != nil {
			t.Errorf("the honest join: %v", err)
		}
	},
	// The person's role is the invite's, which the inviter signed: a
	// relay's change of it in the act is refused (mutant role-from-request).
	"people.role": func(t *testing.T) {
		s := newSignInOrg(t, "ana@example.com")
		_, key, err := NewInvite(s.iss.OrgID())
		if err != nil {
			t.Fatal(err)
		}
		r, err := SignPeople(PeopleAct{OrgID: s.iss.OrgID(), Head: s.iss.Head(), Act: PeopleInvite, Person: "ana@example.com", Role: RoleMember, InviteKey: key}, s.root, nil, s.now)
		if err != nil {
			t.Fatal(err)
		}
		r.Body = []byte(strings.Replace(string(r.Body), `"role":"member"`, `"role":"admin"`, 1))
		if _, err := s.iss.ApplyPeople(r, s.now); !errors.Is(err, ErrRefused) {
			t.Errorf("the invite's role changed: %v, want refused", err)
		}
		s.invites["ana@example.com"] = s.ownerInvite(t, "ana@example.com", RoleMember)
		s.join(t, "ana@example.com")
		if got := s.roleOf("ana@example.com"); got != RoleMember {
			t.Errorf("ana's role %q, want the invite's member", got)
		}
	},
	// An admin's request is signed by the key of a certificate the issuer
	// signed for a person whose role in the log is admin (mutants
	// no-role-check, admin-sig-unchecked, admin-cert-unchecked).
	"people.admin": func(t *testing.T) {
		s := newSignInOrg(t, "ana@example.com")
		s.invites["carol@example.com"] = s.ownerInvite(t, "carol@example.com", RoleAdmin)
		carol := s.join(t, "carol@example.com")
		dan := s.join(t, "dan@example.com")
		forged := forgeCert(t, carol.cert)
		_, key, _ := NewInvite(s.iss.OrgID())
		honest, err := SignPeople(PeopleAct{OrgID: s.iss.OrgID(), Head: s.iss.Head(), Act: PeopleInvite, Person: "eve@example.com", Role: RoleMember, InviteKey: key}, carol.key, carol.cert, s.now)
		if err != nil {
			t.Fatal(err)
		}
		member, err := SignPeople(PeopleAct{OrgID: s.iss.OrgID(), Head: s.iss.Head(), Act: PeopleInvite, Person: "eve@example.com", Role: RoleMember, InviteKey: key}, dan.key, dan.cert, s.now)
		if err != nil {
			t.Fatal(err)
		}
		for what, r := range map[string]PeopleRequest{
			"a member's request":           member,
			"a member's certificate":       {Body: honest.Body, Sig: honest.Sig, Cert: dan.cert},
			"another key's signature":      {Body: honest.Body, Sig: mustSign(t, newKey(t), honest.Body), Cert: carol.cert},
			"a certificate not the issuer": {Body: honest.Body, Sig: honest.Sig, Cert: forged},
			"no signature":                 {Body: honest.Body, Cert: carol.cert},
		} {
			if _, err := s.iss.ApplyPeople(r, s.now); !errors.Is(err, ErrRefused) {
				t.Errorf("%s: %v, want refused", what, err)
			}
		}
		if _, err := s.iss.ApplyPeople(honest, s.now); err != nil {
			t.Errorf("the honest request: %v", err)
		}
	},
	// An act names the log's head after the roster's last change: the
	// relay's replay of an applied act, after another act, and an act
	// naming a head the log never had are refused (mutant act-no-head).
	"people.head": func(t *testing.T) {
		s := newSignInOrg(t, "ana@example.com")
		s.join(t, "dan@example.com")
		sign := func(role string) PeopleRequest {
			r, err := SignPeople(PeopleAct{OrgID: s.iss.OrgID(), Head: s.iss.Head(), Act: PeopleRole, Person: "dan@example.com", Role: role}, s.root, nil, s.now)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		promote := sign(RoleAdmin)
		if _, err := s.iss.ApplyPeople(promote, s.now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.iss.ApplyPeople(sign(RoleMember), s.now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.iss.ApplyPeople(promote, s.now); !errors.Is(err, ErrRefused) {
			t.Errorf("the promotion replayed after the demotion: %v, want refused", err)
		}
		reopened, err := Open(s.lines, s.iss.key, s.sink) // the roster's last change from the log
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reopened.ApplyPeople(promote, s.now); !errors.Is(err, ErrRefused) {
			t.Errorf("the promotion replayed to the reopened issuer: %v, want refused", err)
		}
		if got := s.roleOf("dan@example.com"); got != RoleMember {
			t.Errorf("dan is %q, want member", got)
		}
		other, err := SignPeople(PeopleAct{OrgID: s.iss.OrgID(), Head: strings.Repeat("0", 64), Act: PeopleRole, Person: "dan@example.com", Role: RoleAdmin}, s.root, nil, s.now)
		if err != nil {
			t.Fatal(err)
		}
		// The reopened issuer is the restarted one: s.iss writes no more (two writers after one head are a fork, OrgMove.tla AtMostOneIssuer).
		if _, err := reopened.ApplyPeople(other, s.now); !errors.Is(err, ErrRefused) {
			t.Errorf("a head the log never had: %v, want refused", err)
		}
	},
	// The issuer refuses a removed person's join, renewal, sign-in again
	// and admin request (mutants admin-after-offboard, rejoin-old-invite;
	// people.pv no-deny).
	"people.removed": func(t *testing.T) {
		s := newSignInOrg(t, "ana@example.com")
		s.invites["carol@example.com"] = s.ownerInvite(t, "carol@example.com", RoleAdmin)
		carol := s.join(t, "carol@example.com")
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRemove, Person: "carol@example.com"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.adminInvite(t, carol, "eve@example.com", RoleMember); !errors.Is(err, ErrRefused) {
			t.Errorf("a removed admin's request: %v, want refused", err)
		}
		if _, _, _, err := renewDaily(t, s.org, carol.cert, carol.key, t0, t0.Add(time.Hour)); !errors.Is(err, ErrRefused) {
			t.Errorf("a removed person's renewal: %v, want refused", err)
		}
		if _, err := s.enrol(t, newDevice(t), func(c map[string]any) { c["email"] = "carol@example.com" }); !errors.Is(err, ErrRefused) {
			t.Errorf("a removed person's join: %v, want refused", err)
		}
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleInvite, Person: "carol@example.com", Role: RoleMember, InviteKey: newKey(t).Public().(ed25519.PublicKey)}); !errors.Is(err, ErrRefused) {
			t.Errorf("a removed person invited again: %v, want refused", err)
		}
	},
}

// TestPeopleModelBindings runs every row; each is a BIND id of people.pv.
func TestPeopleModelBindings(t *testing.T) {
	src, err := os.ReadFile("../../spec/proverif/people.pv")
	if err != nil {
		t.Fatal(err)
	}
	for id, row := range peopleBindings {
		if !strings.Contains(string(src), "BIND:"+id+" ") {
			t.Errorf("people.pv declares no BIND:%s", id)
		}
		t.Run(id, row)
	}
}

// forgeCert is a copy of der's certificate signed by another key: the
// same subject, serial and key.
func forgeCert(t *testing.T, der []byte) []byte {
	t.Helper()
	c := parse(t, der)
	k := newKey(t)
	parent := *c
	parent.PublicKey = k.Public()
	f, err := x509.CreateCertificate(rand.Reader, c, &parent, c.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// entryOf is a log line's entry.
func entryOf(t *testing.T, line []byte) Entry {
	t.Helper()
	var e Entry
	if err := json.Unmarshal(line, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// signJoin is the invite's proof over r's keys for organisation orgID.
func signJoin(k ed25519.PrivateKey, orgID string, r *SignInRequest) []byte {
	return ed25519.Sign(k, joinMessage(orgID, r.CSR, r.RelayKey))
}

// mustSign is k's signature over a people act's body.
func mustSign(t *testing.T, k ed25519.PrivateKey, body []byte) []byte {
	t.Helper()
	return ed25519.Sign(k, append([]byte(peoplePrefix), body...))
}

// The people in the signed status (the relay server's PersonEnrol spec ApplyStatus): the roster with each role and removal, a person
// removed whom an owner's code enrolled (not in the roster) included, and
// each member's person; the relay revokes a removed person's machines from
// it and the dashboard shows it.
func TestSignedStatusCarriesPeople(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	ana := s.join(t, "ana@example.com")
	s.codeDeviceAt(t, "raj-mac", "raj@example.com", "m-rajmac")
	if _, err := s.iss.RevokePerson("raj@example.com", s.now); err != nil {
		t.Fatal(err)
	}
	st := func() Status {
		t.Helper()
		ss, err := s.iss.SignedStatus(s.now)
		if err != nil {
			t.Fatal(err)
		}
		v, _, err := VerifyStatus(ss, s.org.rootCrt)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	got := st().People
	if len(got) == 2 && got[0].Email == "ana@example.com" && got[0].Joined.IsZero() {
		t.Fatalf("ana's join time: %+v", got[0])
	}
	for i := range got {
		got[i].Joined = time.Time{}
	}
	want := []Person{{Email: "ana@example.com", Role: RoleMember}, {Email: "raj@example.com", Removed: true}}
	if !slices.Equal(got, want) {
		t.Fatalf("people %+v, want %+v", got, want)
	}
	// An open invite and a person's unused code are in the status (the
	// People dashboard's Invited list and "waiting to join");
	// a redeemed invite is not.
	s.ownerInvite(t, "lee@example.com", RoleAdmin)
	if _, err := s.iss.MakeDeviceToken("ana-phone", []string{"web"}, "", Device{Person: "ana@example.com", App: "send"}, time.Hour, s.now); err != nil {
		t.Fatal(err)
	}
	v := st()
	if len(v.Invites) != 1 || v.Invites[0].Person != "lee@example.com" || v.Invites[0].Role != RoleAdmin || !v.Invites[0].Expires.After(s.now) || v.Invites[0].ID == "" {
		t.Fatalf("invites %+v", v.Invites)
	}
	if i := slices.IndexFunc(v.Tokens, func(k StatusToken) bool { return k.Name == "ana-phone" }); i < 0 || v.Tokens[i].Person != "ana@example.com" {
		t.Fatalf("tokens %+v", v.Tokens)
	}
	name := parse(t, ana.cert).Subject.CommonName
	i := slices.IndexFunc(st().Members, func(m StatusMember) bool { return m.Name == name })
	if i < 0 || st().Members[i].Person != "ana@example.com" {
		t.Fatalf("members %+v: %s's person", st().Members, name)
	}
	if _, err := s.actRemoval(t, s.root, nil, PeopleAct{Act: PeopleRemove, Person: "ana@example.com"}); err != nil {
		t.Fatal(err)
	}
	if got := st().People; !got[0].Removed || !got[0].RemovedAt.Equal(s.now) {
		t.Fatalf("people after ana's removal %+v (removed at %s)", got, s.now)
	}
}

// People.tla Cancel, CancelledNeverRedeemed (mutants cancel-ignored,
// admin-cancels-admin): the owner cancels a person's open invite, an admin
// a member's only; the cancelled invite is refused at join, is not in the
// status, stays void after a replay of the log, and the person can be
// invited again.
func TestCancelVoidsAnInvite(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	cancel := func(key crypto.Signer, cert []byte, email string) error {
		t.Helper()
		return s.act(t, key, cert, PeopleAct{Act: PeopleCancel, Person: email})
	}
	if err := cancel(s.root, nil, "ana@example.com"); !errors.Is(err, ErrRefused) {
		t.Fatalf("a cancel with no open invite: %v, want refused", err)
	}
	s.invites["ana@example.com"] = s.ownerInvite(t, "ana@example.com", RoleMember)
	if err := cancel(s.root, nil, "ana@example.com"); err != nil {
		t.Fatalf("the owner's cancel: %v", err)
	}
	if err := cancel(s.root, nil, "ana@example.com"); !errors.Is(err, ErrRefused) {
		t.Fatalf("a cancel of a cancelled invite: %v, want refused", err)
	}
	if _, err := s.enrol(t, newDevice(t), func(c map[string]any) { c["email"], c["sub"] = "ana@example.com", "sub-ana" }); !errors.Is(err, ErrRefused) {
		t.Fatalf("a join by a cancelled invite: %v, want refused", err)
	}
	st, err := s.iss.SignedStatus(s.now)
	if err != nil {
		t.Fatal(err)
	}
	v, _, err := VerifyStatus(st, s.org.rootCrt)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Invites) != 0 {
		t.Fatalf("status invites after the cancel %+v", v.Invites)
	}
	re, err := Open(s.lines, s.iss.key, s.sink)
	if err != nil {
		t.Fatal(err)
	}
	if re.roster.openInvite("ana@example.com", s.now) || !re.roster.invites[inviteID(mustInviteKey(t, s.invites["ana@example.com"]))].void {
		t.Fatal("the cancel lost at a replay of the log")
	}
	s.invites["ana@example.com"] = s.ownerInvite(t, "ana@example.com", RoleMember)
	s.join(t, "ana@example.com")

	s.invites["carol@example.com"] = s.ownerInvite(t, "carol@example.com", RoleAdmin)
	carol := s.join(t, "carol@example.com")
	s.ownerInvite(t, "eve@example.com", RoleAdmin)
	if err := cancel(carol.key, carol.cert, "eve@example.com"); !errors.Is(err, ErrRefused) {
		t.Fatalf("an admin's cancel of an admin's invite: %v, want refused", err)
	}
	if _, err := s.adminInvite(t, carol, "dan@example.com", RoleMember); err != nil {
		t.Fatal(err)
	}
	if err := cancel(carol.key, carol.cert, "dan@example.com"); err != nil {
		t.Fatalf("an admin's cancel of a member's invite: %v", err)
	}
}

func mustInviteKey(t *testing.T, invite string) []byte {
	t.Helper()
	_, k, err := parseInvite(invite)
	if err != nil {
		t.Fatal(err)
	}
	return k.Public().(ed25519.PublicKey)
}

// SignPeople keeps a caller's NotAfter earlier than OrderLife (a request
// the relay shows expired is never applied after it); zero or later is
// OrderLife.
func TestSignPeopleKeepsAnEarlierBound(t *testing.T) {
	s := newSignInOrg(t, "alice@example.com")
	notAfter := func(a PeopleAct) time.Time {
		t.Helper()
		r, err := SignPeople(a, s.root, nil, s.now)
		if err != nil {
			t.Fatal(err)
		}
		var got PeopleAct
		if err := json.Unmarshal(r.Body, &got); err != nil {
			t.Fatal(err)
		}
		return got.NotAfter
	}
	if got := notAfter(PeopleAct{}); !got.Equal(s.now.Add(OrderLife)) {
		t.Fatalf("zero NotAfter signed as %s, want now + OrderLife", got)
	}
	if got := notAfter(PeopleAct{NotAfter: s.now.Add(2 * OrderLife)}); !got.Equal(s.now.Add(OrderLife)) {
		t.Fatalf("NotAfter past OrderLife signed as %s, want capped", got)
	}
	_, key, err := NewInvite(s.iss.OrgID())
	if err != nil {
		t.Fatal(err)
	}
	soon := s.now.Add(time.Minute)
	a := PeopleAct{OrgID: s.iss.OrgID(), Head: s.iss.Head(), Act: PeopleInvite, Person: "ana@example.com", Role: RoleMember, InviteKey: key, NotAfter: soon}
	if got := notAfter(a); !got.Equal(soon) {
		t.Fatalf("NotAfter %s signed as %s", soon, got)
	}
	r, err := SignPeople(a, s.root, nil, s.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.iss.ApplyPeople(r, soon.Add(time.Second)); !errors.Is(err, ErrRefused) {
		t.Fatalf("an act applied after its NotAfter: %v, want refused", err)
	}
	if _, err := s.iss.ApplyPeople(r, s.now); err != nil {
		t.Fatalf("an act applied before its NotAfter: %v", err)
	}
}

// An act whose end the roster holds is refused as ErrAlready, a removal's
// with what the first one filed, also by an issuer opened again from its
// log: who sent it finishes the member log's half (spec/rootheld/RoleChange.tla
// IssuerStep). An admin who may not remove an admin learns nothing of one's
// removal.
func TestActTheRosterHoldsIsAlready(t *testing.T) {
	t.Parallel()
	s := newSignInOrg(t, "ana@example.com")
	s.join(t, "ana@example.com")
	bob := s.join(t, "bob@example.com")
	for _, p := range []string{"ana@example.com", "bob@example.com"} {
		if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: p, Role: RoleAdmin}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: "ana@example.com", Role: RoleAdmin}); !errors.Is(err, ErrAlready) || !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "ana@example.com is admin already") {
		t.Fatalf("a role ana has: %v", err)
	}
	remove := PeopleAct{Act: PeopleRemove, Person: "ana@example.com"}
	first, err := s.actRemoval(t, s.root, nil, remove)
	if err != nil || len(first.Filed) != 1 || first.CRL == 0 {
		t.Fatalf("the removal: %+v %v", first, err)
	}
	if _, err := s.iss.CRL(s.now); err != nil { // a later CRL changes nothing of what the first one answered
		t.Fatal(err)
	}
	if again, err := s.actRemoval(t, bob.key, bob.cert, remove); errors.Is(err, ErrAlready) || !errors.Is(err, ErrRefused) || again.Person != "" {
		t.Fatalf("an admin asks an admin's removal again: %+v %v", again, err)
	}
	if s.iss, err = Open(s.lines, s.iss.key, s.sink); err != nil {
		t.Fatal(err)
	}
	if again, err := s.actRemoval(t, s.root, nil, remove); !errors.Is(err, ErrAlready) || !reflect.DeepEqual(again, first) {
		t.Fatalf("the removal again: %+v %v, want %+v", again, err, first)
	}
	if err := s.act(t, s.root, nil, PeopleAct{Act: PeopleRole, Person: "nobody@example.com", Role: RoleAdmin}); errors.Is(err, ErrAlready) || !errors.Is(err, ErrRefused) {
		t.Fatalf("a role for a stranger: %v", err)
	}
}
