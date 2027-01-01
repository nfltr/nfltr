// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// An approval counts only from a key that is valid now (chain, CRL,
// NotAfter, member log) and that the root or the person bound to the
// named approver; a direct grant's revoke takes effect whichever issuer
// the session presents and whichever kind of key granted it.

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

func keyIDOf(t testing.TB, c *x509.Certificate) string {
	t.Helper()
	k, err := orglog.KeyID(c.PublicKey)
	check(t, err)
	return k
}

// A server of the owner (web-7: no admin key) signs a cross-organisation
// approval for another organisation's engineer, and db-1 admits the
// engineer: by the issuer's carrier, and by a direct grant with no issuer
// in the path. CrossGrant.tla CustomerOnly: "every session stands on a
// grant the customer's root or an approver of that service signed".
func TestOwnersServerApprovesNoVendor(t *testing.T) {
	t.Parallel()
	x := newXGOrg(t)
	owner := "owner@" + Domain(x.c.orgID)
	cl := x.c.memberLog(t)
	srv, srvKey := x.c.person(t, "web-7", "", "web") // enrolled by the owner's code: no person of its own
	cl.addAs(srv, "web-7", owner, []string{"web"})
	_, err := cl.take(x.c.ver)
	check(t, err)
	if err := x.admit(t, signed(t, x.act(nil), srv, srvKey)); err == nil {
		t.Fatal("web-7 approves a vendor before the owner is named an approver")
	}
	cl.approvers("pg", "machine:db-1", owner) // orgcli ownerApproves: the root names its owner
	_, err = cl.take(x.c.ver)
	check(t, err)
	if ApprovesAny(x.c.ver.log.State(), keyIDOf(t, srv)) {
		t.Fatal("web-7 holds an admin key")
	}
	var failed []string
	if err := x.admit(t, signed(t, x.act(nil), srv, srvKey)); err == nil {
		failed = append(failed, "by the issuer's carrier")
	}
	k, err := orglog.KeyID(x.eng.PublicKey)
	check(t, err)
	direct := withRequest(t, signed(t, x.act(func(a *GrantAct) { a.Key = k }), srv, srvKey), testRequest(x.c.orgID, x.vorg, ""), x.eng)
	if _, err := x.admitDirect(t, direct, x.at); err == nil {
		failed = append(failed, "by a direct grant (no issuer in the path)")
	}
	if len(failed) > 0 {
		t.Fatalf("the root named the owner (%s) the approver of machine:db-1/pg; web-7, a server the member log files under the owner (no admin key, not the owner's machine), signed a cross-organisation approval and db-1 admits the vendor's engineer %v", owner, failed)
	}
}

// The same server grants itself the service: its principal is
// machine:web-7 (grantPrincipal: the owner's machines ask as themselves),
// its approval's signer is the owner's person, so "an approver never
// approves their own request" does not see it. Grant.tla ApprovedOnly:
// "... by one of the service's approvers in the log or by one who approves
// any ..., not the requester".
func TestOwnersServerApprovesNoRequest(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	owner := "owner@" + Domain(g.o.orgID)
	srv, srvKey := g.o.person(t, "web-7", "", "ci")
	g.l.addAs(srv, "web-7", owner, []string{"ci"})
	g.l.approvers("pg", "machine:db-1", owner)
	_, err := g.l.take(g.o.ver)
	check(t, err)
	checked, err := g.o.ver.Check(srv, g.o.iss, Peer{}, g.at)
	check(t, err)
	if who := g.o.ver.grantPrincipal(checked); who != "machine:web-7" {
		t.Fatalf("web-7 asks as %s", who)
	}
	a := g.directAct(t, func(a *GrantAct) { a.Who, a.Key = "machine:web-7", keyIDOf(t, srv) })
	body, err := json.Marshal(a)
	check(t, err)
	sa, err := json.Marshal(SignedAct{Body: body, Sig: ed25519.Sign(srvKey, append([]byte(GrantActPrefix), body...)), Cert: srv.Raw})
	check(t, err)
	sa = withRequest(t, sa, testRequest(g.o.orgID, "", ""), srv)
	c, err := DirectCarrier(sa, srv, srvKey)
	check(t, err)
	if _, err := AdmitClient(g.o.ver, &Rules{}, []*x509.Certificate{srv, g.o.iss, c}, g.self, []string{"pg"}, g.at); err == nil {
		t.Fatalf("the root named the owner (%s) the approver of machine:db-1/pg; web-7, a server the member log files under the owner, signed a direct grant of its own request with its own machine key, and db-1 admits web-7 to pg: no rule, no approver's machine, no issuer", owner)
	}
	// bob's request, approved by the server: a member's grant by a machine
	// that is no approver's.
	if _, err := g.admitDirect(t, g.signedBy(t, g.directAct(t, nil), srv, srvKey), g.at); err == nil {
		t.Fatalf("web-7, a server the member log files under the owner, approved bob's request for machine:db-1/pg and db-1 admits bob")
	}
}

// An admin approves any member's grant and no other organisation's
// (crossSigner: "never by an admin key alone"; CrossGrant.tla CustomerOnly,
// mutant approver-any-service). An admin also adds machines to the member
// log for any person (orglog OpMachineAdd: "the root or an admin adds a
// machine"): one entry files a key the admin holds under the named
// approver's person, and that key's cross-organisation approval is
// admitted. The separation is the admin's choice, not the root's.
func TestAdminFiledKeyApprovesNoVendor(t *testing.T) {
	t.Parallel()
	x := newXGOrg(t)
	cl := x.c.memberLog(t)
	dave, daveKey := x.c.person(t, "dave-1", "dave@acme.com", "ci")
	cl.add(dave)
	dk, err := orglog.EncodeKey(dave.PublicKey)
	check(t, err)
	cl.sign(x.c.rootKey, orglog.OpDelegate, orglog.Delegate{Key: dk, Person: "dave@acme.com", Machine: "dave-1"})
	_, err = cl.take(x.c.ver)
	check(t, err)
	if err := x.admit(t, signed(t, x.act(nil), dave, daveKey)); err == nil {
		t.Fatal("an admin's own key approves a vendor")
	}
	k2 := newKey(t)
	tmpl := leafTemplate(t, x.c.orgID, "ana-2", nil, t0)
	tmpl.EmailAddresses = []string{"ana@acme.com"}
	second := mint(t, tmpl, x.c.iss, k2.Public(), x.c.issKey) // the issuer certifies what the log names: the binding refuses it, not the chain
	ek, err := orglog.EncodeKey(k2.Public())
	check(t, err)
	cl.sign(daveKey, orglog.OpMachineAdd, orglog.MachineAdd{Key: ek, Machine: "ana-2", Person: "ana@acme.com", Groups: []string{}})
	_, err = cl.take(x.c.ver)
	check(t, err)
	if err := x.admit(t, signed(t, x.act(nil), second, k2)); err == nil {
		t.Fatal("the admin dave added a key of his own to the member log as ana-2, a machine of ana (the approver the root named for machine:db-1/pg), signed a cross-organisation approval with it, and db-1 admits the vendor's engineer")
	}
}

// An approval's signer is checked in the member log only (approver:
// "a machine key the member log binds to a person"); no revocation list is
// read for it. ana's machine on the issuer's list (nfltr machines revoke
// on an issuer's machine that is no member lists it and writes no log
// entry; an interrupted revoke leaves the same) and still in the log:
// its key signs approvals db-1 admits, carried and direct.
func TestRevokedApproverMachineApprovesNothing(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	g.o.revoke(g.ana)
	g.o.takeCRL(t, g.at)
	if _, err := g.o.ver.Check(g.ana, g.o.iss, Peer{}, g.at); err == nil {
		t.Fatal("ana's machine is not refused as revoked")
	}
	var admitted []string
	if err := g.admit(t, g.honest(t)); err == nil {
		admitted = append(admitted, "by the issuer's carrier")
	}
	if _, err := g.admitDirect(t, g.direct(t, nil), g.at); err == nil {
		admitted = append(admitted, "by a direct grant")
	}
	if len(admitted) > 0 {
		t.Fatalf("ana's machine ana-1 is on the issuer's list db-1 holds (its own session is refused as revoked), and an approval its key signs after that admits bob %v: the approval's signer is read in the member log only", admitted)
	}
}

// The same for another organisation: the key of ana's revoked machine
// signs a direct cross-organisation grant (no issuer in the path) for an
// engineer of an organisation the grant names, and db-1 admits it. Whoever
// holds a revoked approver's machine key lets in an organisation of their
// own making.
func TestRevokedApproverMachineLetsNoVendorIn(t *testing.T) {
	t.Parallel()
	x := newXGOrg(t)
	x.c.revoke(x.ana)
	x.c.takeCRL(t, x.at)
	if _, err := x.c.ver.Check(x.ana, x.c.iss, Peer{}, x.at); err == nil {
		t.Fatal("ana's machine is not refused as revoked")
	}
	if _, err := x.admitDirect(t, x.crossDirect(t, nil), x.at); err == nil {
		t.Fatal("ana's machine ana-1 is on the customer's issuer's list db-1 holds, and a direct cross-organisation grant its key signs admits the vendor's engineer: no issuer, no list read for the signer")
	}
}

// An approver's certificate that ended (its key still in the member log)
// signs no approval a serving machine admits: after its NotAfter no list
// speaks for its serial, so only the certificate's own end stops a key
// the issuer revoked. Grant.tla ValidKeyOnly.
func TestExpiredApproverCertificateApprovesNothing(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	tmpl := leafTemplate(t, g.o.orgID, "ana-1", []string{"ci"}, t0)
	tmpl.NotBefore, tmpl.NotAfter = t0.Add(-2*time.Hour), t0.Add(-time.Hour) // ended before g.at
	tmpl.EmailAddresses = []string{"ana@acme.com"}
	expired := mint(t, tmpl, g.o.iss, g.ana.PublicKey, g.o.issKey)
	a := approval(t, g.o.orgID, "r-12345678", "person:bob@acme.com", "machine:db-1", "pg", g.until, expired, g.anaKey)
	refusedWith(t, "an ended approver certificate", g.admit(t, a), "is not valid now")
}

// A session on a grant ends no later than its signer's certificate: the
// serving machine checks it again then, and refuses.
func TestGrantSessionEndsWithItsSignersCertificate(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	end := g.at.Add(10 * time.Minute) // before the grant's own end (g.until)
	tmpl := leafTemplate(t, g.o.orgID, "ana-1", []string{"ci"}, t0)
	tmpl.NotAfter = end
	tmpl.EmailAddresses = []string{"ana@acme.com"}
	short := mint(t, tmpl, g.o.iss, g.ana.PublicKey, g.o.issKey)
	sa := g.signedBy(t, g.directAct(t, nil), short, g.anaKey)
	until, err := g.admitDirect(t, sa, g.at)
	check(t, err)
	if !until.Equal(end) {
		t.Fatalf("the session ends at %s, want its signer's certificate's end %s (the grant's own: %s)", until, end, g.until)
	}
	_, err = g.admitDirect(t, sa, end.Add(time.Second))
	refusedWith(t, "past the signer's certificate's end", err, "is not valid now")
}

// Which machine key answers for a person (ApproverOf): the one the root
// bound to them, by its own invite or code or by delegating it; and of
// the owner the same.
func TestApproverOf(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t) // ana-1: the root's own entry binds it to ana
	owner := "owner@" + Domain(g.o.orgID)
	enc := func(c *x509.Certificate) string {
		k, err := orglog.EncodeKey(c.PublicKey)
		check(t, err)
		return k
	}
	desk, _ := g.o.person(t, "desk", "", "ci")
	g.l.addAs(desk, "desk", owner, []string{"ci"})
	g.l.sign(g.o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: enc(desk), Person: owner, Machine: "desk"}) // nfltr org init
	web, _ := g.o.person(t, "web-7", "", "ci")
	g.l.addAs(web, "web-7", owner, []string{"ci"}) // a server by the root's own code
	web9, _ := g.o.person(t, "web-9", "", "ci")
	g.l.addAs(web9, "web-9", owner, []string{"ci"}, orglog.MayApprove)
	web8, _ := g.o.person(t, "web-8", "", "ci")
	code := newKey(t)
	ck, err := orglog.EncodeKey(code.Public())
	check(t, err)
	deskKey, _ := leafKeys.Load(string(desk.Raw))
	g.l.sign(deskKey.(ed25519.PrivateKey), orglog.OpCode, orglog.Code{Key: ck, Person: owner, Names: []string{"*"}, Groups: []string{"ci"}, Expires: t0.Add(time.Hour).Format(time.RFC3339)})
	g.l.sign(code, orglog.OpRedeem, orglog.Redeem{Key: enc(web8), Machine: "web-8"}) // nfltr machines add on the owner's machine
	ana2, _ := g.o.person(t, "ana-2", "ana@acme.com", "ci")
	code2 := newKey(t)
	ck2, err := orglog.EncodeKey(code2.Public())
	check(t, err)
	g.l.sign(g.anaKey, orglog.OpCode, orglog.Code{Key: ck2, Person: "ana@acme.com", Names: []string{"*"}, Groups: []string{"ci"}, Expires: t0.Add(time.Hour).Format(time.RFC3339)})
	g.l.sign(code2, orglog.OpRedeem, orglog.Redeem{Key: enc(ana2), Machine: "ana-2"}) // ana's second device, by her own code
	ana3, _ := g.o.person(t, "ana-3", "ana@acme.com", "ci")
	g.l.sign(deskKey.(ed25519.PrivateKey), orglog.OpMachineAdd, orglog.MachineAdd{Key: enc(ana3), Machine: "ana-3", Person: "ana@acme.com", Groups: []string{"ci"}}) // filed by an admin
	gone, _ := g.o.person(t, "ana-4", "ana@acme.com", "ci")
	g.l.add(gone)
	g.l.remove(gone)
	st := g.l.log.State()
	for _, tc := range []struct {
		name   string
		cert   *x509.Certificate
		person string
	}{
		{"the machine the root bound to ana", g.ana, "ana@acme.com"},
		{"the owner's own machine, delegated", desk, owner},
		{"a server the root's code enrolled under the owner", web, ""},
		{"a server added from the owner's machine", web8, ""},
		{"a machine the root added for the owner naming approve", web9, owner},
		{"ana's second device, by her own code", ana2, ""},
		{"a key an admin filed under ana", ana3, ""},
		{"a removed machine of ana", gone, ""},
	} {
		if person, ok := ApproverOf(st, g.o.orgID, keyIDOf(t, tc.cert)); person != tc.person || ok != (tc.person != "") {
			t.Errorf("%s: approval key of %q (%v), want %q", tc.name, person, ok, tc.person)
		}
	}
}

// The key that asks never approves its own request, whatever person the
// log names for it: the owner's own machine asks as a machine
// (grantPrincipal) and, an admin key, approves any member's request, but
// not its own. Grant.tla ApprovedOnly (self-approve).
func TestApproverNeverApprovesItsOwnKeysRequest(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	owner := "owner@" + Domain(g.o.orgID)
	desk, deskKey := g.o.person(t, "desk", "", "ci")
	g.l.addAs(desk, "desk", owner, []string{"ci"})
	dk, err := orglog.EncodeKey(desk.PublicKey)
	check(t, err)
	g.l.sign(g.o.rootKey, orglog.OpDelegate, orglog.Delegate{Key: dk, Person: owner, Machine: "desk"})
	_, err = g.l.take(g.o.ver)
	check(t, err)
	if _, err := g.admitDirect(t, g.signedBy(t, g.directAct(t, nil), desk, deskKey), g.at); err != nil {
		t.Fatalf("the owner's machine approves bob's request: %v", err)
	}
	a := g.directAct(t, func(a *GrantAct) { a.Who, a.Key = "machine:desk", keyIDOf(t, desk) })
	sa := withRequest(t, g.signedBy(t, a, desk, deskKey), testRequest(g.o.orgID, "", ""), desk)
	c, err := DirectCarrier(sa, desk, deskKey)
	check(t, err)
	_, err = AdmitClient(g.o.ver, &Rules{}, []*x509.Certificate{desk, g.o.iss, c}, g.self, []string{"pg"}, g.at)
	refusedWith(t, "the owner's machine approving its own request", err, "never approves their own request")
}

// CheckApprover, what nfltr access approve asks before it signs, names
// where to approve instead on a machine that is no approval key.
func TestCheckApproverNamesTheApprovalKey(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	owner := "owner@" + Domain(g.o.orgID)
	web, _ := g.o.person(t, "web-7", "", "ci")
	g.l.addAs(web, "web-7", owner, []string{"ci"})
	ana2, _ := g.o.person(t, "ana-2", "ana@acme.com", "ci")
	code := newKey(t)
	ck, err := orglog.EncodeKey(code.Public())
	check(t, err)
	ak, err := orglog.EncodeKey(ana2.PublicKey)
	check(t, err)
	g.l.sign(g.anaKey, orglog.OpCode, orglog.Code{Key: ck, Person: "ana@acme.com", Names: []string{"*"}, Groups: []string{"ci"}, Expires: t0.Add(time.Hour).Format(time.RFC3339)})
	g.l.sign(code, orglog.OpRedeem, orglog.Redeem{Key: ak, Machine: "ana-2"})
	g.l.approvers("pg", "machine:db-1", "ana@acme.com", owner)
	_, err = g.l.take(g.o.ver)
	check(t, err)
	for _, tc := range []struct {
		cert *x509.Certificate
		want string
	}{
		{web, "machine web-7 was enrolled by the owner and approves nothing: approve on the owner's own machine (the one that ran nfltr org init)"},
		{ana2, "approve on the machine ana@acme.com joined the organisation with, or have the root enrol a passkey for them (on the root's machine: nfltr access approvers --enrol ana@acme.com --origin URL)"},
	} {
		for _, check := range []func(*x509.Certificate, string, string, string) error{g.o.ver.CheckApprover, g.o.ver.CheckCrossApprover} {
			err := check(tc.cert, "machine:db-1", "pg", "person:bob@acme.com")
			if !errors.As(err, new(*NotApprovalKeyError)) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: %v, want a refusal saying %q", tc.cert.Subject.CommonName, err, tc.want)
			}
		}
	}
	if err := g.o.ver.CheckApprover(g.ana, "machine:db-1", "pg", "person:bob@acme.com"); err != nil {
		t.Errorf("ana's approval key: %v", err)
	}
}

// A revoked direct grant is refused by the list of the issuer the session
// presents (checkDirect: v.crls[issuer key]) and by no other list the
// machine holds. With a second issuer's list held (the organisation
// certified a new issuer; the old one's list has not lapsed), a revoke the
// new issuer lists does not end the grant for a member whose certificate
// the old issuer signed: Verifier.DirectRevoked says revoked, CheckGrant
// admits. CrossGrant.tla HeldCuts (direct): "no open session is one that a
// CRL ... the agent holds refuses".
func TestDirectRevokeOnAnyHeldList(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	sa := g.direct(t, nil)
	old := g.o.iss
	k, _ := leafKeys.Load(string(g.bob.Raw))
	c, err := DirectCarrier(sa, g.bob, k.(ed25519.PrivateKey))
	check(t, err)
	if _, _, err := g.o.ver.CheckGrant(c, old, g.bob, g.bobChecked, g.self, []string{"pg"}, g.at); err != nil {
		t.Fatalf("the direct grant before its revoke: %v", err)
	}
	g.o.certifyIssuer(t, t0) // a new issuer under the same root
	g.o.revoked = append(g.o.revoked, DirectSerial(g.o.orgID, "r-12345678"))
	g.o.takeCRL(t, g.at) // its list names the request's direct grants
	if _, ok := g.o.ver.DirectRevoked("r-12345678"); !ok {
		t.Fatal("the verifier holds no list naming the revoke")
	}
	if _, _, err := g.o.ver.CheckGrant(c, old, g.bob, g.bobChecked, g.self, []string{"pg"}, g.at); err == nil {
		t.Fatal("the machine holds a list of the organisation's issuer that names request r-12345678 revoked (DirectRevoked: true), and admits its direct grant: only the list of the issuer the session presents is read")
	}
}

// The cross-organisation shape of the same: the fourth certificate (the
// customer's issuer, AdmitClient) of a direct grant's session is the
// client's choice and is not checked to the root; it only picks which held
// list is read. The vendor's engineer picks the issuer whose list does not
// name the revoke.
func TestCrossDirectRevokeWhicheverIssuerPresented(t *testing.T) {
	t.Parallel()
	x := newXGOrg(t)
	sa := x.crossDirect(t, nil)
	old := x.c.iss
	k, _ := leafKeys.Load(string(x.eng.Raw))
	gc, err := DirectCarrier(sa, x.eng, k.(ed25519.PrivateKey))
	check(t, err)
	x.c.certifyIssuer(t, t0)
	x.c.revoked = append(x.c.revoked, DirectSerial(x.c.orgID, "r-12345678"))
	x.c.takeCRL(t, x.at)
	if _, _, err := x.c.ver.CheckCrossGrant(gc, x.c.iss, x.eng, x.v.iss, x.self, []string{"pg"}, x.at); err == nil {
		t.Fatal("the revoked direct grant is admitted beside the issuer that lists it")
	}
	certs := []*x509.Certificate{x.eng, x.v.iss, gc, old}
	if _, err := AdmitClient(x.c.ver, &Rules{}, certs, x.self, []string{"pg"}, x.at); err == nil {
		t.Fatal("the vendor's engineer presents the customer's former issuer as the fourth certificate and its revoked direct grant is admitted: the machine holds the list that names the revoke (DirectRevoked) and does not read it")
	}
}

// An approver key (a passkey, a phone app's key) signs a direct grant a
// serving machine admits (checkApproval: approver, then checkDirect), and
// its revoke of that grant is one no serving machine takes directly
// (takeGrantRevoke reads a machine certificate's or the root's signature
// only): the revoke reaches it by the issuer's list alone.
func TestPasskeyRevokeOfADirectGrantIsTaken(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	p := newSoftPasskey(t)
	p.enrol(t, g.l)
	_, err := g.l.take(g.o.ver)
	check(t, err)
	body, err := json.Marshal(g.directAct(t, nil))
	check(t, err)
	sa, err := json.Marshal(p.sign(t, body, nil))
	check(t, err)
	sa = withRequest(t, sa, testRequest(g.o.orgID, "", ""), g.bob)
	if _, err := g.admitDirect(t, sa, g.at); err != nil {
		t.Skipf("a passkey's direct grant is not admitted here (%v): nothing to revoke", err)
	}
	rev, err := json.Marshal(GrantAct{OrgID: g.o.orgID, Act: GrantRevokeAct, ID: "r-12345678", NotAfter: t0.Add(time.Hour)})
	check(t, err)
	raw, err := json.Marshal(p.sign(t, rev, nil))
	check(t, err)
	terr := g.o.ver.TakeGrantRevoke(raw)
	if _, err := g.admitDirect(t, sa, g.at); err == nil {
		t.Fatalf("the approver key that signed the direct grant signed its revoke, the serving machine was handed it (TakeGrantRevoke: %v) and still admits the grant: only the issuer's list ends it", terr)
	}
}

// A passkey's revoke ends only the grants that passkey signed, and only a
// passkey the member log admits signs one: a stranger's, and one over
// another act's challenge, are refused and kept nowhere.
func TestPasskeyRevokeIsItsOwnGrantsOnly(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	p := newSoftPasskey(t)
	p.enrol(t, g.l)
	_, err := g.l.take(g.o.ver)
	check(t, err)
	rev, err := json.Marshal(GrantAct{OrgID: g.o.orgID, Act: GrantRevokeAct, ID: "r-12345678", NotAfter: t0.Add(time.Hour)})
	check(t, err)
	stranger, err := json.Marshal(newSoftPasskey(t).sign(t, rev, nil))
	check(t, err)
	refusedWith(t, "a revoke by a passkey the log does not name", g.o.ver.TakeGrantRevoke(stranger), "no approver key the member log admits")
	other := p.sign(t, []byte(`{"act":"revoke"}`), nil)
	other.Body = rev
	swapped, err := json.Marshal(other)
	check(t, err)
	refusedWith(t, "a passkey's signature over another act", g.o.ver.TakeGrantRevoke(swapped), "another challenge")
	raw, err := json.Marshal(p.sign(t, rev, nil))
	check(t, err)
	check(t, g.o.ver.TakeGrantRevoke(raw))
	if _, err := g.admitDirect(t, g.direct(t, nil), g.at); err != nil {
		t.Fatalf("the passkey's revoke ended the grant ana's machine signed for the same request: %v", err)
	}
}

// A passkey's revoke is kept across a restart: the kept line is read
// after the member log that names the passkey. CrossGrant.tla RevokeKept.
func TestPasskeyRevokeKeptAcrossRestart(t *testing.T) {
	//serial: enrols machines on disk at the wall clock (newGossipFleet)
	f := newGossipFleet(t)
	p := newSoftPasskey(t)
	f.l.sign(f.o.rootKey, orglog.OpPersonAdd, orglog.PersonAdd{Email: "ana@acme.com"}) // the passkey's person
	p.enrol(t, f.l)
	f.l.write(f.dir("web"))
	_, err := f.web.TakeGossip(f.l.lines(), nil, nil)
	check(t, err)
	rev, err := json.Marshal(GrantAct{OrgID: f.o.orgID, Act: GrantRevokeAct, ID: "r-1", NotAfter: time.Now().Add(time.Hour)})
	check(t, err)
	raw, err := json.Marshal(p.sign(t, rev, nil))
	check(t, err)
	if changed, err := f.web.TakeRevokes([][]byte{raw}); !changed || err != nil {
		t.Fatalf("web did not take the passkey's revoke: %v", err)
	}
	if got := load(t, f.dir("web")).RevokesBy(p.id(t)); len(got.Revokes) != 1 {
		t.Fatalf("web, restarted, holds %d revokes of the passkey, want 1: the kept line was read before the member log", len(got.Revokes))
	}
}

// The issuer moved: ana's certificate is still the former issuer's, bob
// renewed into the new one, and db-1 holds both lists. Her approval is
// checked through her own certificate's issuer, not the session's.
func TestApprovalSignedUnderTheFormerIssuerCounts(t *testing.T) {
	t.Parallel()
	g := newGrantOrg(t)
	sa := g.direct(t, nil)
	k, _ := leafKeys.Load(string(g.bob.Raw))
	g.o.certifyIssuer(t, t0)
	g.o.takeCRL(t, g.at)
	tmpl := leafTemplate(t, g.o.orgID, "bob-1", []string{"ci"}, t0)
	tmpl.EmailAddresses = []string{"bob@acme.com"}
	bob := mint(t, tmpl, g.o.iss, g.bob.PublicKey, g.o.issKey)
	c, err := DirectCarrier(sa, bob, k.(ed25519.PrivateKey))
	check(t, err)
	if _, err := AdmitClient(g.o.ver, &Rules{}, []*x509.Certificate{bob, g.o.iss, c}, g.self, []string{"pg"}, g.at); err != nil {
		t.Fatalf("ana's approval, signed under the former issuer's certificate: %v", err)
	}
}
