// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// A restore from a backup that predates a revoke (spec/enrol/Enrol.tla
// NoRenewAfterRevoke under Restore; spec/grant/Grant.tla RevokeBound;
// spec/orgmove/OrgMove.tla RevokedStaysRevoked): what the fleet saw
// revoked stays revoked, past the last certificate of the machine and for
// as long as it could renew (RenewGrace).

// restoreRevoked: web-1 enrolled, a backup, web-1 renewed, revoked and the
// CRL published to the fleet, the copy restored RestoreQuiet later. It
// returns the restored issuer, web-1's certificate the copy knows and the
// one it does not, a renewal with either, and the restore's time.
func restoreRevoked(t *testing.T) (o *org, n *Issuer, certs [2][]byte, sign func(cert []byte, at time.Time) ([]byte, error), at time.Time) {
	t.Helper()
	o = newOrg(t)
	cert, k := o.enrol(t, "web-1", "web")
	l := backup(o)
	// A renewal after the copy, for the same key (the member log's key).
	der, err := o.iss.Renew(NewRenewRequest(cert.Raw, k, csr(t, k, "web-1")), t0.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.iss.Revoke("web-1", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	crl := o.published(t, t0.Add(time.Hour)) // the fleet (o.ver) has seen web-1 revoked
	for _, c := range [][]byte{cert.Raw, der} {
		if _, err := o.ver.Check(parse(t, c), o.iss.Cert(), orgid.Peer{}, t0.Add(time.Hour)); err == nil {
			t.Fatal("setup: the fleet admits a revoked certificate")
		}
	}
	at = t0.Add(time.Hour + RestoreQuiet)
	n, _ = l.restored(t, crl, at)
	sign = func(c []byte, when time.Time) ([]byte, error) {
		return n.Renew(NewRenewRequest(c, k, csr(t, k, "web-1")), when)
	}
	return o, n, [2][]byte{cert.Raw, der}, sign, at
}

// Within MachineLife of the restore both certificates are refused.
func TestRestoreRefusesARevokedNameAtOnce(t *testing.T) {
	t.Parallel()
	_, _, certs, renew, at := restoreRevoked(t)
	for i, c := range certs {
		if _, err := renew(c, at.Add(MachineLife-time.Second)); !errors.Is(err, ErrRefused) {
			t.Fatalf("certificate %d renewed within MachineLife of the restore: %v", i, err)
		}
	}
}

// MachineLife after the restore the certificate the copy knows is expired,
// inside RenewGrace, and still refused (mutant
// drop-revoked-after-machinelife).
func TestRestoreNeverRenewsARevokedName(t *testing.T) {
	t.Parallel()
	o, n, certs, renew, at := restoreRevoked(t)
	when := at.Add(MachineLife)
	der, err := renew(certs[0], when)
	if err == nil {
		// End to end: the fleet's verifier, which took the CRL revoking
		// web-1, admits the new certificate under the restored issuer's CRL.
		crl, cerr := n.CRL(when)
		if cerr != nil {
			t.Fatal(cerr)
		}
		if terr := o.ver.TakeCRL(crl, n.Cert(), when); terr != nil {
			t.Fatalf("the fleet refuses the restored issuer's CRL: %v", terr)
		}
		id, verr := o.ver.Check(parse(t, der), n.Cert(), orgid.Peer{Name: "web-1"}, when)
		t.Fatalf("the restored issuer renewed revoked web-1 %s after the restore (the copy's serial, expired, inside RenewGrace %s): NoRenewAfterRevoke / RevokedStaysRevoked broken; the fleet's verifier that saw the revoke then checks the new certificate: admitted=%v (name %q groups %v, err %v)",
			when.Sub(at), RenewGrace, verr == nil, id.Name, id.Groups, verr)
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("renewal: %v, want refused", err)
	}
}

// The same for the certificate the copy never saw (renewed after the copy,
// revoked with the name): never adopted.
func TestRestoreNeverAdoptsARevokedCertificate(t *testing.T) {
	t.Parallel()
	o, n, certs, renew, at := restoreRevoked(t)
	when := at.Add(MachineLife)
	der, err := renew(certs[1], when)
	if err == nil {
		crl, cerr := n.CRL(when)
		if cerr != nil {
			t.Fatal(cerr)
		}
		if terr := o.ver.TakeCRL(crl, n.Cert(), when); terr != nil {
			t.Fatalf("the fleet refuses the restored issuer's CRL: %v", terr)
		}
		_, verr := o.ver.Check(parse(t, der), n.Cert(), orgid.Peer{Name: "web-1"}, when)
		t.Fatalf("the restored issuer adopted and renewed a certificate of revoked web-1 that the copy never saw, %s after the restore: NoRenewAfterRevoke / RevokedStaysRevoked broken; fleet verifier admitted=%v (err %v)", when.Sub(at), verr == nil, verr)
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("renewal: %v, want refused", err)
	}
}

// A grant lasts up to MaxGrantFor and its only revocation at a serving
// machine is its serial on the issuer's CRL: a grant revoked after the copy
// is refused until it ends (Grant.tla RevokeBound), not for MachineLife.
func TestRestoreKeepsARevokedGrantUntilItEnds(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	phone := o.enrolPhone(t, "alice@acme.com")
	if _, err := o.ver.TakeLog(o.vlog.log.Lines()); err != nil {
		t.Fatal(err)
	}
	o.vlog.checkpoint(t, o.ver, o.root)
	r := o.ask(t, "req-00000001", 3*24*time.Hour, at)
	// By passkey: one alice's machine signed ends with its certificate.
	g, err := o.iss.ApplyGrant(phone.sign(t, o, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest, Who: r.Who, Where: r.Where, Service: r.Service, Until: at.Add(3 * 24 * time.Hour)}, at), at)
	if err != nil {
		t.Fatal(err)
	}
	c := o.grantCert(t, g.Serial, at)
	l := backup(o.org) // the copy holds the grant, not its revoke
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: g.Serial}, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	crl := o.published(t, at.Add(2*time.Minute))
	if _, err := o.admit(t, o.bob, c, "web", at.Add(3*time.Minute)); err == nil {
		t.Fatal("setup: the revoked grant is admitted before the restore")
	}
	restoredAt := at.Add(2*time.Minute + RestoreQuiet)
	n, _ := l.restored(t, crl, restoredAt)

	// bob is still a member: he renews under the restored issuer (his key,
	// the one the grant is for).
	bk := o.bob.key.(ed25519.PrivateKey)
	der, err := n.Renew(NewRenewRequest(o.bob.cert.Raw, bk, csr(t, bk, "bob-mac")), restoredAt.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bob := member{parse(t, der), bk}

	check := func(when time.Time) error {
		crl, err := n.CRL(when)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.ver.TakeCRL(crl, n.Cert(), when); err != nil {
			t.Fatalf("the fleet refuses the restored issuer's CRL: %v", err)
		}
		_, err = o.admit(t, bob, c, "web", when)
		return err
	}
	if err := check(restoredAt.Add(MachineLife - time.Minute)); err == nil || !strings.Contains(err.Error(), "was revoked") {
		t.Fatalf("the revoked grant within MachineLife of the restore: %v, want it refused as revoked", err)
	}
	when := restoredAt.Add(MachineLife)
	if err := check(when); err == nil || !strings.Contains(err.Error(), "was revoked") {
		t.Fatalf("grant %s, revoked before the restore and seen revoked by this serving machine, is not refused as revoked (%v) %s after the restore (%s before its own end %s): the restore carries a revoked serial for MachineLife (%s), a grant lasts up to %s (Grant.tla RevokeBound, OrgMove.tla RevokedStaysRevoked)",
			g.Serial, err, when.Sub(restoredAt), g.Until.Sub(when).Round(time.Minute), g.Until.UTC().Format(time.RFC3339), MachineLife, MaxGrantFor)
	}
}

// The CRL lists only unexpired certificates, so a machine revoked two days
// before the loss is on no carrier but the status: it never renews, enrols
// or rebinds with the restored issuer, reopened from its log too (Enrol.tla
// NoRenewAfterRevoke, mutant restore-crl-only).
func TestRestoreRevokesWhatTheCRLNoLongerLists(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	cert, key := o.enrol(t, "web-1", "web")
	l := backup(o)
	if err := o.iss.Revoke("web-1", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	crl := o.published(t, t0.Add(48*time.Hour))
	if listedIn(t, crl, cert) {
		t.Fatal("setup: the CRL still lists the expired certificate")
	}
	at := t0.Add(51 * time.Hour)
	n, lines := l.restored(t, crl, at)
	for _, what := range []string{"restored", "reopened"} {
		iss := n
		if what == "reopened" { // after the first one's acts: one issuer at a time on the log
			var err error
			if iss, err = Open(*lines, o.iss.key, func([]byte) error { return nil }); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := iss.Renew(NewRenewRequest(cert.Raw, key, csr(t, newKey(t), "web-1")), at); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "web-1 is revoked") {
			t.Fatalf("%s: a machine revoked after the copy renewed: %v", what, err)
		}
		if _, err := iss.MakeRebindToken("web-1", "m-new", time.Hour, at); err == nil {
			t.Fatalf("%s: a rebind token for a revoked name", what)
		}
	}
}

// A machine that joined and was revoked after the copy: its name is not
// certified again, and its certificate stays listed.
func TestRestoreRevokesANameTheCopyNeverSaw(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	l := backup(o)
	cert, key := o.enrol(t, "web-9", "web")
	if err := o.iss.Revoke("web-9", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	crl := o.published(t, t0.Add(time.Hour))
	at := t0.Add(4 * time.Hour)
	n, _ := l.restored(t, crl, at)
	if _, err := n.MakeToken("web-9", []string{"web"}, "", time.Hour, at); err == nil {
		t.Fatal("a code for a name revoked after the copy")
	}
	if _, err := n.Renew(NewRenewRequest(cert.Raw, key, csr(t, newKey(t), "web-9")), at); !errors.Is(err, ErrRefused) {
		t.Fatalf("a name revoked after the copy renewed: %v", err)
	}
	der, err := n.CRL(at)
	if err != nil {
		t.Fatal(err)
	}
	if !listedIn(t, der, cert) {
		t.Fatal("the restored issuer's CRL does not list it")
	}
}

// A person removed and an app revoked after the copy enrol no more, and
// their machines are revoked.
func TestRestoreKeepsARemovedPersonAndARevokedApp(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	l := backup(o)
	if _, err := o.iss.RevokePerson("eve@example.com", t0); err != nil {
		t.Fatal(err)
	}
	if err := o.iss.RevokeApp("notes", t0); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(3 * time.Hour)
	n, _ := l.restored(t, o.published(t, t0), at)
	for _, d := range []Device{{Person: "eve@example.com"}, {App: "notes"}} {
		if _, err := n.MakeDeviceToken("web-1", []string{"web"}, "", d, time.Hour, at); !errors.Is(err, ErrRefused) {
			t.Fatalf("%+v enrols after the restore: %v", d, err)
		}
	}
}

// A grant given and revoked after the copy: the copy does not know when it
// ends, so its serial is listed with no end (Grant.tla RevokeBound, mutant
// drop-revoked-after-machinelife).
func TestRestoreKeepsARevokedGrantTheCopyNeverSaw(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	l := backup(o.org)
	at := t0.Add(time.Minute)
	r := o.ask(t, "req-00000001", 3*24*time.Hour, at)
	g, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest}, at)
	if err != nil {
		t.Fatal(err)
	}
	c := o.grantCert(t, g.Serial, at)
	if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: g.Serial}, at); err != nil {
		t.Fatal(err)
	}
	crl := o.published(t, at)
	n, _ := l.restored(t, crl, at.Add(RestoreQuiet))
	der, err := n.CRL(g.Until.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !listedIn(t, der, c) {
		t.Fatal("a grant revoked after the copy is off the CRL before it ends")
	}
}

// A machine moved to other groups after the copy: its certificate is
// listed, not revoked for good; it renews, into the groups it moved to.
func TestRestoreRenewsAMovedMachineIntoItsNewGroups(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	cert, key := o.enrol(t, "web-1", "web")
	l := backup(o)
	if _, err := o.iss.ApplyOrder(o.moveOrder(t, "web-1", cert, []string{"db"}, t0), t0); err != nil {
		t.Fatal(err)
	}
	crl := o.published(t, t0)
	if !listedIn(t, crl, cert) {
		t.Fatal("setup: the move did not list the certificate")
	}
	at := t0.Add(3 * time.Hour)
	n, _ := l.restored(t, crl, at)
	der, err := n.Renew(NewRenewRequest(cert.Raw, key, csr(t, key, "web-1")), at)
	if err != nil {
		t.Fatalf("a moved machine does not renew: %v", err)
	}
	if gs := parse(t, der).Subject.OrganizationalUnit; !slices.Equal(gs, []string{"db"}) {
		t.Fatalf("renewed into %v, want the [db] it moved to", gs)
	}
}

// A restore without all the lost issuer last published writes nothing.
func TestRestoreRefusesAnIncompleteSet(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	l := backup(o)
	first := o.holds(t, o.published(t, t0))
	if err := func() error { _, err := o.iss.RevokePerson("eve@example.com", t0); return err }(); err != nil {
		t.Fatal(err)
	}
	last := o.holds(t, o.published(t, t0.Add(time.Hour)))
	p := newOrg(t)
	foreign := p.holds(t, p.published(t, t0.Add(time.Hour)))
	var forged SignedStatus
	if err := json.Unmarshal(last.Status, &forged); err != nil {
		t.Fatal(err)
	}
	forged.Body = bytes.Replace(forged.Body, []byte(`"removed":true`), []byte(`"removed":false`), 1)
	fb, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	lines := append([][]byte(nil), l.copy...)
	n, err := Open(lines, o.iss.key, func([]byte) error { return errors.New("written") })
	if err != nil {
		t.Fatal(err)
	}
	at := t0.Add(4 * time.Hour)
	for name, c := range map[string]struct {
		p    Published
		want string
	}{
		"no CRL":                   {Published{Status: last.Status}, "no CRL"},
		"no status":                {Published{CRL: last.CRL}, "no signed status"},
		"an older status":          {Published{CRL: last.CRL, Status: first.Status}, "the newest status is of CRL #1, the newest CRL is #2"},
		"an older CRL":             {Published{CRL: first.CRL, Status: last.Status}, "the issuer signed CRL #2, the newest CRL given is #1"},
		"another issuer's status":  {Published{CRL: last.CRL, Status: foreign.Status}, "not the organisation root's"},
		"a status changed on it":   {Published{CRL: last.CRL, Status: fb}, "no signed status"},
		"a status that is no JSON": {Published{CRL: last.CRL, Status: []byte("x")}, "no signed status"},
	} {
		if _, err := n.Restore(c.p, at); !errors.Is(err, ErrIncomplete) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A member's status completes a relay's that is forged or older.
	n, err = Open(lines, o.iss.key, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	got, err := n.Restore(Published{CRL: first.CRL, Status: fb}, at, first, last)
	if err != nil || !slices.Equal(got, []string{"eve@example.com"}) {
		t.Fatalf("restored with a member's status: %v %v", got, err)
	}
}

// The restore takes the member log entries the copy lacks: a machine
// removed there, even with no status showing it yet, is refused; without
// a log that goes on from the copy's nothing is written.
func TestRestoreTakesTheMemberLog(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	c, k, err := o.redeem(t, o.code(t, o.owner, "db"), "db-1")
	if err != nil {
		t.Fatal(err)
	}
	l, held := backup(o.org), o.iss.MemberLog()
	p := o.holds(t, o.published(t, t0))
	o.must(t, o.root, orglog.OpMachineRemove, orglog.MachineRemove{Key: keyID(t, k.Public())})
	lines := append([][]byte(nil), l.copy...)
	n, err := Open(lines, o.iss.key, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	var kept [][]byte
	if err := n.TakeMemberLog(held, func(b []byte) error { kept = append(kept, b); return nil }); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(3 * time.Hour)
	other := newLogOrg(t)
	for name, log := range map[string][][]byte{"none": nil, "one behind the copy's": held[:len(held)-1], "another organisation's": other.iss.MemberLog()} {
		p.Log = log
		if _, err := n.Restore(p, at); !errors.Is(err, ErrIncomplete) || !strings.Contains(err.Error(), "no member log") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	p.Log = held // as long as the copy's: nothing to take
	if _, err := n.Restore(p, at, Published{Log: o.iss.MemberLog()}); err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || !slices.EqualFunc(n.MemberLog(), o.iss.MemberLog(), bytes.Equal) {
		t.Fatalf("%d entries kept, the log %d long, want the lost issuer's %d", len(kept), len(n.MemberLog()), len(o.iss.MemberLog()))
	}
	if _, err := n.Renew(NewRenewRequest(c.Raw, k, csr(t, k, "db-1")), at); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "db-1 is revoked") {
		t.Fatalf("a machine the log removed after the copy renewed: %v", err)
	}
}

// The signer of an entry the copy never saw is no stranger to the restored
// issuer: a code made after the copy is known by the log the restore took.
func TestRestoreKnowsTheSignersOfTheLogItTook(t *testing.T) {
	t.Parallel()
	o := newLogOrg(t)
	l, held := backup(o.org), o.iss.MemberLog()
	code := o.code(t, o.owner, "db")
	p := o.holds(t, o.published(t, t0))
	p.Log = o.iss.MemberLog()
	n, err := Open(append([][]byte(nil), l.copy...), o.iss.key, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := n.TakeMemberLog(held, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	line := o.sign(t, code, orglog.OpRedeem, orglog.Redeem{Key: encKey(t, k.Public()), Machine: "db-1"})
	if err := n.CheckLogEntry(line); !errors.Is(err, orglog.ErrAuthority) {
		t.Fatalf("setup: the copy knows a code made after it: %v", err)
	}
	if _, err := n.Restore(p, t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := n.CheckLogEntry(line); err != nil {
		t.Fatalf("a code of the log the restore took: %v", err)
	}
}

// A status too small for every member lists the revoked first and says it
// lists them all; one that cannot is refused by a restore.
func TestStatusListsEveryRevocation(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	fill := func(prefix string, revoked bool, k int) {
		for j := range k {
			o.iss.names[fmt.Sprintf("%s-%d", prefix, j)] = &nameRec{serials: []string{fmt.Sprintf("%x", j+1)}, revoked: revoked}
		}
	}
	l := backup(o)
	crl := o.published(t, t0)
	fill("live", false, MaxStatusMembers)
	fill("gone", true, 100)
	p := o.holds(t, crl)
	var s SignedStatus
	if err := json.Unmarshal(p.Status, &s); err != nil {
		t.Fatal(err)
	}
	st, _, err := VerifyStatus(s, o.rootCrt)
	if err != nil {
		t.Fatal(err)
	}
	gone := 0
	for _, m := range st.Members {
		if m.Revoked {
			gone++
		}
	}
	if !st.Truncated || !st.RevokedAll || gone != 100 {
		t.Fatalf("truncated %v, revoked all %v, %d revoked listed; want 100", st.Truncated, st.RevokedAll, gone)
	}
	fill("gone", true, MaxStatusMembers+1)
	n, err := Open(l.copy, o.iss.key, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.Restore(o.holds(t, crl), t0.Add(3*time.Hour)); !errors.Is(err, ErrIncomplete) || !strings.Contains(err.Error(), "does not list every revoked name") {
		t.Fatalf("a restore from a status that lists not every revoked name: %v", err)
	}
}

// A log restored by nfltr before the status was taken names no revoked
// machine: the serials its restore took never renew all the same (mutant
// drop-revoked-after-machinelife-renews).
func TestAnEarlierRestoresSerialsNeverRenew(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	cert, key := o.enrol(t, "web-1", "web")
	l := backup(o)
	if err := o.iss.Revoke("web-1", t0); err != nil {
		t.Fatal(err)
	}
	n, err := Open(l.copy, o.iss.key, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := n.commit(Entry{Time: t0.Add(time.Hour), Act: ActRestored, Number: 1, NotAfter: t0.Add(time.Hour), Serials: []string{serialOf(cert)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Renew(NewRenewRequest(cert.Raw, key, csr(t, newKey(t), "web-1")), t0.Add(time.Hour+MachineLife)); !errors.Is(err, ErrRefused) {
		t.Fatalf("a serial an earlier restore took renewed: %v", err)
	}
}

// The serials a restore took from the published CRL, whose ends its copy does
// not know, leave the CRL once none of them can stand: not a day before, and
// not never.
func TestRestoredSerialsLeaveTheCRL(t *testing.T) {
	t.Parallel()
	_, n, _, _, at := restoreRevoked(t)
	n.carried["0123456789abcdef"] = false // one the copy knows nothing of
	has := func(at time.Time) bool { return slices.Contains(n.carriedSerials(nil, at), "0123456789abcdef") }
	if !has(at) || !has(at.Add(OrderLife+MaxGrantFor)) || !has(at.Add(carriedLife-time.Second)) {
		t.Error("a restored serial left the CRL while its grant or certificate may stand")
	}
	if has(at.Add(carriedLife)) {
		t.Error("a restored serial stays on the CRL for good")
	}
}

// The issuer's mark on the relay's copy names a CRL that no carrier given
// holds: nothing is restored from the older one, which misses a revoke.
func TestRestoreTakesNoCRLOlderThanTheMark(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	o.enrol(t, "web-1", "web")
	l := backup(o)
	at := t0.Add(time.Hour)
	crl := o.published(t, at)
	at = at.Add(2 * RestoreQuiet)
	n, err := Open(append([][]byte(nil), l.copy...), o.iss.key, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	p := o.holds(t, crl)
	p.Newest = parseCRLNumber(t, crl) + 1
	if _, err := n.Restore(p, at, o.holds(t, crl)); !errors.Is(err, ErrIncomplete) || !strings.Contains(err.Error(), "as the newest") {
		t.Fatalf("restored from a CRL older than the mark names: %v", err)
	}
	p.Newest--
	if _, err := n.Restore(p, at); err != nil {
		t.Errorf("the CRL the mark names: %v", err)
	}
}

func parseCRLNumber(t *testing.T, der []byte) int64 {
	t.Helper()
	l, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	return l.Number.Int64()
}
