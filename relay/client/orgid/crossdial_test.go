// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A vendor's machine checks its customer's serving machine under the
// customer's root and CRL alone: it holds no member log of the customer
// (the relay gives another account none), and a verifier that is not
// Foreign admits no one without it.
func TestForeignVerifierChecksWithoutTheMemberLog(t *testing.T) {
	c := newTestOrg(t, t0)
	db, _ := c.enrol(t, "db-1", "db")
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	check(t, ver.TakeCRL(c.crl(t, t0), c.iss, t0))
	at := t0.Add(time.Minute)
	if _, err := ver.Check(db, c.iss, Peer{Name: "db-1"}, at); !errors.Is(err, ErrNoMemberLog) {
		t.Fatalf("a verifier of the machine's own organisation, no log held: %v", err)
	}
	ver.Foreign()
	id, err := ver.Check(db, c.iss, Peer{Name: "db-1"}, at)
	if err != nil || id.Name != "db-1" {
		t.Fatalf("the customer's db-1 under its root and CRL: %+v, %v", id, err)
	}
	if _, err := ver.Check(db, c.iss, Peer{Name: "db-2"}, at); err == nil {
		t.Error("db-1 was taken for db-2")
	}
	other := newTestOrg(t, t0)
	odb, _ := other.enrol(t, "db-1", "db")
	if _, err := ver.Check(odb, other.iss, Peer{Name: "db-1"}, at); err == nil {
		t.Error("a db-1 of another root was admitted")
	}
	c.revoke(db)
	check(t, ver.TakeCRL(c.crl(t, at), c.iss, at))
	if _, err := ver.Check(db, c.iss, Peer{Name: "db-1"}, at); err == nil {
		t.Error("a revoked db-1 was admitted")
	}
}

// heldOf is the organisation whose grant m holds for where/service at now.
func heldOf(m *Identity, where, service string, now time.Time) string {
	for _, h := range m.CrossHeld(now) {
		if h.Where == where && h.Service == service {
			return h.Org
		}
	}
	return ""
}

// TakeCrossOrg takes the customer's grants from the issuer's answer: the
// issuer under the customer's root, and only grants that issuer signed.
func TestTakeCrossOrgFromTheAnswer(t *testing.T) {
	c, v := newTestOrg(t, t0), newTestOrg(t, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	eng := v.enrolDir(t, dir, "eng-1", time.Now().Add(-time.Minute))
	m := load(t, dir)
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	ver.Foreign()
	until := time.Now().Add(time.Hour)
	g := c.grantCert(t, eng, "person:eng@vendor.example", "machine:db-1", "pg", until, nil)
	forged := newTestOrg(t, t0).grantCert(t, eng, "person:eng@vendor.example", "machine:db-2", "pg", until, nil)
	if err := m.TakeCrossOrg(c.orgID, ver, v.iss, []*x509.Certificate{g}); err == nil {
		t.Fatal("an issuer of another root was taken as the customer's")
	}
	check(t, m.TakeCrossOrg(c.orgID, ver, c.iss, []*x509.Certificate{g, forged}))
	if got := heldOf(m, "db-1", "pg", time.Now()); got != c.orgID {
		t.Errorf("the grant for db-1/pg names organisation %q, want %s", got, c.orgID)
	}
	if got := heldOf(m, "db-2", "pg", time.Now()); got != "" {
		t.Errorf("a grant the customer's issuer did not sign is held for %s", got)
	}
	if held := m.CrossHeld(time.Now()); len(held) != 1 || held[0].Org != c.orgID || held[0].Where != "db-1" || held[0].Service != "pg" || !held[0].Until.Equal(g.NotAfter) {
		t.Errorf("the services held: %+v, want db-1/pg of %s until the grant's end", held, c.orgID)
	}
	if held := m.CrossHeld(until.Add(time.Second)); len(held) != 0 {
		t.Errorf("an ended grant is still held: %+v", held)
	}
	if got := heldOf(m, "web-1", "pg", time.Now()); got != "" {
		t.Errorf("a bare name with no grant is %s's, not this organisation's", got)
	}
}

// A grant the customer revoked is on its CRL, which the vendor's machine
// holds: its session presents the grant still in force, not the revoked
// one that ends later (before: the latest-ending grant was presented, so
// after a revoke a new, shorter grant was never used until the revoked
// one's end), and a service whose only grant is revoked is not held.
func TestCrossGrantRevokedOnTheCRLIsNotPresented(t *testing.T) {
	c, v := newTestOrg(t, t0), newTestOrg(t, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	eng := v.enrolDir(t, dir, "eng-1", time.Now().Add(-time.Minute))
	m := load(t, dir)
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	ver.Foreign()
	now := time.Now()
	long := c.grantCert(t, eng, "person:eng@vendor.example", "machine:db-1", "pg", now.Add(time.Hour), nil)
	short := c.grantCert(t, eng, "person:eng@vendor.example", "machine:db-1", "pg", now.Add(time.Minute), nil)
	only := c.grantCert(t, eng, "person:eng@vendor.example", "machine:db-2", "pg", now.Add(time.Hour), nil)
	c.revoke(long)
	c.revoke(only)
	check(t, ver.TakeCRL(c.crl(t, now), c.iss, now))
	check(t, m.TakeCrossOrg(c.orgID, ver, c.iss, []*x509.Certificate{long, short, only}))
	cert, err := m.CrossClientTLS(c.orgID, "db-1", "pg", nil).GetClientCertificate(nil)
	check(t, err)
	if n := len(cert.Certificate); n < 2 || string(cert.Certificate[n-2]) != string(short.Raw) {
		t.Error("the session presents the revoked grant, not the one in force")
	}
	if got := heldOf(m, "db-2", "pg", now); got != "" {
		t.Errorf("a service whose only grant is revoked is held for %s", got)
	}
	if held := m.CrossHeld(now); len(held) != 1 || held[0].Where != "db-1" || !held[0].Until.Equal(short.NotAfter) {
		t.Errorf("the services held: %+v, want db-1/pg until the unrevoked grant's end", held)
	}
}

// A direct grant of the customer's approver (TakeDirectGrant, no issuer
// signed it) is a held service too: CrossHeld lists what CrossClientTLS dials.
// A member's direct grant of the machine's own organisation is not.
func TestCrossHeldListsDirectGrants(t *testing.T) {
	c, v := newTestOrg(t, t0), newTestOrg(t, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	eng := v.enrolDir(t, dir, "eng-1", time.Now().Add(-time.Minute))
	m := load(t, dir)
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	ver.Foreign()
	check(t, m.TakeCrossOrg(c.orgID, ver, c.iss, nil))
	key, err := orglog.KeyID(eng.PublicKey)
	check(t, err)
	now := time.Now()
	until := now.Add(time.Hour).Truncate(time.Second)
	for _, a := range []GrantAct{
		{OrgID: c.orgID, VOrg: "vendor", Act: GrantApproveAct, ID: "r-1", Where: "machine:db-1", Service: "pg", Key: key, NB: now.Add(-time.Minute), Until: until},
		{OrgID: v.orgID, Act: GrantApproveAct, ID: "r-2", Where: "machine:web", Service: "svc", Key: key, NB: now.Add(-time.Minute), Until: until},
	} {
		check(t, m.TakeDirectGrant(mustJSON(t, SignedAct{Body: mustJSON(t, a)})))
	}
	if got := heldOf(m, "db-1", "pg", now); got != c.orgID {
		t.Fatalf("the direct grant for db-1/pg is held for %q, want %s", got, c.orgID)
	}
	if held := m.CrossHeld(now); len(held) != 1 || held[0].Org != c.orgID || held[0].Where != "db-1" || held[0].Service != "pg" || !held[0].Until.Equal(until) {
		t.Errorf("the services held: %+v, want db-1/pg of %s until the direct grant's end", held, c.orgID)
	}
	if held := m.CrossHeld(until); len(held) != 0 {
		t.Errorf("an ended direct grant is still held: %+v", held)
	}
}

// A machine reads its grants again from their drop box at every attempt
// (nfltr access grants, every dial, refused or not): a grant GrantsFile
// already holds is not written again, so the file holds each grant once
// however often it is read, in whatever spacing the box returns it. A
// second grant is added beside the first, and a grant whose earlier
// write a crash cut short is written whole.
func TestTakeDirectGrantReadAgainIsKeptOnce(t *testing.T) {
	t.Parallel()
	c, v := newTestOrg(t, t0), newTestOrg(t, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	eng := v.enrolDir(t, dir, "eng-1", time.Now().Add(-time.Minute))
	m := load(t, dir)
	ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
	check(t, err)
	ver.Foreign()
	check(t, m.TakeCrossOrg(c.orgID, ver, c.iss, nil))
	key, err := orglog.KeyID(eng.PublicKey)
	check(t, err)
	now := time.Now()
	grant := func(id, where string) []byte {
		return mustJSON(t, SignedAct{Body: mustJSON(t, GrantAct{OrgID: c.orgID, VOrg: "vendor", Act: GrantApproveAct, ID: id, Where: "machine:" + where, Service: "pg", Key: key, NB: now.Add(-time.Minute), Until: now.Add(time.Hour)})})
	}
	file := func() string {
		b, err := os.ReadFile(filepath.Join(dir, GrantsFile))
		check(t, err)
		return string(b)
	}
	g1, g2 := grant("r-1", "db-1"), grant("r-2", "db-2")
	check(t, m.TakeDirectGrant(g1))
	once := file()
	if once != string(g1)+"\n" {
		t.Fatalf("the file after one grant: %q, want the grant on one line", once)
	}
	var spaced bytes.Buffer
	check(t, json.Indent(&spaced, g1, "", "  "))
	for range 90 { // ninety refused attempts, each reading the box again
		check(t, m.TakeDirectGrant(g1))
		check(t, m.TakeDirectGrant(spaced.Bytes()))
	}
	if got := file(); got != once {
		t.Fatalf("a grant read again from its box grew the file from %d to %d bytes: every attempt adds a line, with no bound", len(once), len(got))
	}
	check(t, m.TakeDirectGrant(g2))
	check(t, m.TakeDirectGrant(g1))
	check(t, m.TakeDirectGrant(g2))
	if got, want := file(), string(g1)+"\n"+string(g2)+"\n"; got != want {
		t.Fatalf("the file after a second grant, each read again: %d bytes, want both grants once (%d bytes)", len(got), len(want))
	}
	// A crash cut r-2's write before its line's end: it was never taken,
	// and the next read of the box writes it whole.
	check(t, os.WriteFile(filepath.Join(dir, GrantsFile), []byte(string(g1)+"\n"+string(g2)), 0o600))
	check(t, m.TakeDirectGrant(g2))
	if got, want := file(), string(g1)+"\n"+string(g2)+"\n"; got != want {
		t.Fatalf("the file after a cut write was read again: %q, want both grants whole", got)
	}
	for _, where := range []string{"db-1", "db-2"} {
		if got := heldOf(m, where, "pg", now); got != c.orgID {
			t.Errorf("%s/pg is held for %q, want %s", where, got, c.orgID)
		}
	}
}

// presentsTo is the request of the grant m's session to c's db-1/pg
// presents ("" when it presents none).
func presentsTo(t *testing.T, m *Identity, c *testOrg) string {
	t.Helper()
	cert, err := m.CrossClientTLS(c.orgID, "db-1", "pg", nil).GetClientCertificate(nil)
	if err != nil {
		return ""
	}
	g, err := x509.ParseCertificate(cert.Certificate[len(cert.Certificate)-2])
	check(t, err)
	gr, _ := GrantOf(g)
	return gr.Request
}

// TestNewGrantAfterARevokeIsPresented: the customer revoked r-old, which
// ends in 4 hours, then granted r-new for one: the vendor's sessions
// present r-new, whether or not the customer's CRL held here lists the
// revoke yet (its issuer off: only the approver's revoke mailbox has it,
// which another account does not read), and whoever carried each grant.
// Once the CRL lists r-old, it is not presented after r-new's end either.
func TestNewGrantAfterARevokeIsPresented(t *testing.T) {
	t.Parallel()
	for _, listed := range []bool{false, true} {
		for _, issuerCarried := range []bool{false, true} { // r-old, by the issuer too
			c, v := newTestOrg(t, t0), newTestOrg(t, time.Now().Add(-time.Hour))
			dir := t.TempDir()
			eng := v.enrolDir(t, dir, "eng-1", time.Now().Add(-time.Minute))
			m := load(t, dir)
			ver, err := NewVerifier(c.root, c.rec, Fingerprint(c.root), Fingerprint(c.rec))
			check(t, err)
			ver.Foreign()
			key, err := orglog.KeyID(eng.PublicKey)
			check(t, err)
			now := time.Now()
			act := func(id string, signedAgo, ends time.Duration) GrantAct {
				at := now.Add(-signedAgo)
				return GrantAct{OrgID: c.orgID, VOrg: "vendor", Act: GrantApproveAct, ID: id, Who: "person:eng@vendor.example", Where: "machine:db-1", Service: "pg", Key: key, At: at, NB: at, Until: now.Add(ends)}
			}
			old := mustJSON(t, SignedAct{Body: mustJSON(t, act("r-old", 10*time.Minute, 4*time.Hour))})
			var carried []*x509.Certificate
			if issuerCarried {
				g := mint(t, &x509.Certificate{SerialNumber: serialNumber(t), NotBefore: now.Add(-10 * time.Minute), NotAfter: now.Add(4 * time.Hour),
					URIs: []*url.URL{GrantURI(c.orgID, Grant{Request: "r-old", Who: "person:eng@vendor.example", Where: "machine:db-1", Service: "pg", Approval: string(old)})}}, c.iss, eng.PublicKey, c.issKey)
				carried = append(carried, g)
				if listed {
					c.revoke(g)
				}
			}
			if listed {
				c.revoked = append(c.revoked, DirectSerial(c.orgID, "r-old"))
				check(t, ver.TakeCRL(c.crl(t, now), c.iss, now))
			}
			check(t, m.TakeCrossOrg(c.orgID, ver, c.iss, carried))
			check(t, m.TakeDirectGrant(old))
			if got := presentsTo(t, m, c); listed && got != "" || !listed && got != "r-old" {
				t.Errorf("listed %v, issuer-carried %v: with r-old alone the session presents %q", listed, issuerCarried, got)
			}
			if held := m.CrossHeld(now); listed && len(held) != 0 {
				t.Errorf("issuer-carried %v: a revoked grant is held: %+v", issuerCarried, held)
			}
			check(t, m.TakeDirectGrant(mustJSON(t, SignedAct{Body: mustJSON(t, act("r-new", time.Minute, time.Hour))})))
			check(t, m.TakeDirectGrant(old)) // read again from its box, as every nfltr access grants does
			if got := presentsTo(t, m, c); got != "r-new" {
				t.Errorf("listed %v, issuer-carried %v: the session presents %q, want r-new", listed, issuerCarried, got)
			}
			if got := heldOf(m, "db-1", "pg", now.Add(2*time.Hour)); listed && got != "" {
				t.Errorf("issuer-carried %v: r-old is held again after r-new's end", issuerCarried)
			}
		}
	}
}

// TestMembersNewGrantAfterARevokeIsPresented is the same inside one
// organisation: a member's sessions present its newest grant, not a
// revoked one that ends later.
func TestMembersNewGrantAfterARevokeIsPresented(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t, time.Now().Add(-time.Hour))
	dir := t.TempDir()
	cli := o.enrolDir(t, dir, "cli", time.Now().Add(-time.Minute))
	m := load(t, dir)
	key, err := orglog.KeyID(cli.PublicKey)
	check(t, err)
	now := time.Now()
	for _, g := range []struct {
		id        string
		ago, ends time.Duration
	}{{"r-old", 10 * time.Minute, 4 * time.Hour}, {"r-new", time.Minute, time.Hour}} {
		check(t, m.TakeDirectGrant(mustJSON(t, SignedAct{Body: mustJSON(t, GrantAct{OrgID: o.orgID, Act: GrantApproveAct, ID: g.id, Where: "machine:web", Service: "svc", Key: key, NB: now.Add(-g.ago), Until: now.Add(g.ends)})})))
	}
	c, err := m.ClientCertificate("svc", "machine:web")(nil)
	check(t, err)
	g, err := x509.ParseCertificate(c.Certificate[len(c.Certificate)-1])
	check(t, err)
	if gr, _ := GrantOf(g); gr.Request != "r-new" {
		t.Errorf("the session presents %q, want r-new", gr.Request)
	}
}
