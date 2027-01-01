// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package orgmachinetest makes an organisation (orgpki: root, recovery,
// issuer) and enrols machines into directories of the orgmachine layout,
// for tests of organisation mode (orgmachine, transportcli, connect).
package orgmachinetest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// Org is a test organisation; Groups is its issuer's policy.
type Org struct {
	Issuer          *orgpki.Issuer
	root            *x509.Certificate
	rootKey         *ecdsa.PrivateKey
	rec             *x509.Certificate
	recKey, recKey2 ed25519.PrivateKey
	ikey            ed25519.PrivateKey // the issuer's (NamingNoPerson)
	lines           [][]byte           // the issuer's log (NamingNoPerson)
	dirs            []string           // every machine directory, for CRL updates
}

// Groups are the groups the test issuer may issue.
var Groups = []string{"web", "db", "ci"}

// New makes an organisation at now.
func New(t testing.TB, now time.Time) *Org {
	t.Helper()
	return newOrg(t, now, orgpki.MemberLogGenesis)
}

// NewOneKey is New as a release before v2.1.146 made it: one recovery key
// alone replaces its root, and an nfltr of such a release reads its log.
func NewOneKey(t testing.TB, now time.Time) *Org {
	t.Helper()
	return newOrg(t, now, func(root crypto.Signer, id, name string, recovery [2]crypto.PublicKey, now time.Time) ([]byte, error) {
		g := orglog.Genesis{Name: name, Domains: []string{orgid.Domain(id)}}
		var err error
		g.Root, err = orglog.EncodeKey(root.Public())
		check(t, err)
		for _, k := range recovery {
			e, err := orglog.EncodeKey(k)
			check(t, err)
			g.Recovery = append(g.Recovery, e)
		}
		body, err := orglog.Body(g)
		check(t, err)
		return orglog.Sign(root, orglog.Entry{V: 1, N: 1, Prev: orglog.ZeroID, Op: orglog.OpGenesis, At: now.UTC().Format(time.RFC3339), Body: body})
	})
}

func newOrg(t testing.TB, now time.Time, genesis func(crypto.Signer, string, string, [2]crypto.PublicKey, time.Time) ([]byte, error)) *Org {
	t.Helper()
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	id, err := orgpki.OrgID(rk.Public())
	check(t, err)
	root, err := orgpki.NewRoot(rk, id, now)
	check(t, err)
	_, recKey, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	rec, err := orgpki.NewRecovery(recKey, id, now)
	check(t, err)
	ipub, ikey, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	ic, err := orgpki.CertifyIssuer(root, rk, ipub, Groups, now)
	check(t, err)
	lines, err := orgpki.Genesis(root, rec, "test", orgpki.RootFile, ic, now)
	check(t, err)
	o := &Org{root: root, rootKey: rk, rec: rec, recKey: recKey, ikey: ikey}
	iss, err := orgpki.Open(lines, ikey, o.keep)
	check(t, err)
	o.Issuer, o.lines = iss, lines
	// The member log the issuer sequences: the root's genesis,
	// recovery by recKey, and the owner a person.
	_, other, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	g, err := genesis(rk, id, "test", [2]crypto.PublicKey{recKey.Public(), other.Public()}, now)
	check(t, err)
	o.recKey2 = other
	check(t, iss.TakeMemberLog([][]byte{g}, func([]byte) error { return nil }))
	o.logged(t, rk, orglog.OpPersonAdd, orglog.PersonAdd{Email: orgpki.OwnerPerson(id)}, now)
	return o
}

// Delegation is the root's hosted delegation number n for the hosted
// signer's key pub.
func (o *Org) Delegation(t testing.TB, n int64, pub ed25519.PublicKey, now time.Time) orghosted.SignedDelegation {
	t.Helper()
	redate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	d, err := o.Issuer.HostedDelegation(n, pub, redate.Public(), now)
	check(t, err)
	sd, err := orgpki.SignDelegation(o.rootKey, d)
	check(t, err)
	return sd
}

// logged is op signed by s on the issuer's head, appended.
func (o *Org) logged(t testing.TB, s crypto.Signer, op string, body any, now time.Time) {
	t.Helper()
	ch := o.Issuer.MemberLog()
	last, err := orglog.Parse(ch[len(ch)-1])
	check(t, err)
	first, err := orglog.Parse(ch[0])
	check(t, err)
	line, err := orgpki.SignLogEntry(s, first.ID(), last.ID(), last.N, op, body, now)
	check(t, err)
	_, err = o.Issuer.AppendLog(line, now)
	check(t, err)
}

// Approvers has the root name people the approvers of service at place;
// every enrolled machine's log is written again.
func (o *Org) Approvers(t testing.TB, service, place string, now time.Time, people ...string) {
	t.Helper()
	o.logged(t, o.rootKey, orglog.OpApprovers, orglog.Approvers{Service: service, Place: place, Persons: people}, now)
	o.PublishCRL(t, now)
}

// ApproverKey has the root enrol a phone app's key pub as the owner's
// approver key for scope (<place>/<service>); every enrolled machine's log is written again.
func (o *Org) ApproverKey(t testing.TB, pub crypto.PublicKey, now time.Time, scope ...string) {
	t.Helper()
	k, err := orglog.EncodeKey(pub)
	check(t, err)
	o.logged(t, o.rootKey, orglog.OpApproverKey, orglog.ApproverKey{Key: k, Person: orgpki.OwnerPerson(o.Issuer.OrgID()), Scope: scope}, now)
	o.PublishCRL(t, now)
}

// Rotate is the owner's rotation at now: the recovery key certifies a new
// root, which certifies a new issuer. It returns the new root, the
// certificate machines take (Machine.TakeRotation).
func (o *Org) Rotate(t testing.TB, now time.Time) *x509.Certificate {
	t.Helper()
	nk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	cross, err := orgpki.CrossSign(o.rec, o.recKey, nk.Public(), o.root, now)
	check(t, err)
	_, ik, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	check(t, o.Issuer.Rotate(cross, "test-2", "", nk, ik, Groups, now))
	o.root, o.rootKey = cross, nk
	r, err := orglog.EncodeKey(nk.Public())
	check(t, err)
	// The log follows the root: both recovery keys sign it.
	ch := o.Issuer.MemberLog()
	last, err := orglog.Parse(ch[len(ch)-1])
	check(t, err)
	line, err := orgpki.SignBothLogEntry(o.recKey, o.recKey2, orgpki.LogID(orgLog(t, ch)), last.ID(), last.N, orglog.OpRotate, &orglog.RotateBoth{Crit: true, Root: r, Cert: base64.StdEncoding.EncodeToString(cross.Raw)}, now)
	check(t, err)
	_, err = o.Issuer.AppendLog(line, now)
	check(t, err)
	return cross
}

// orgLog is the member log of lines.
func orgLog(t testing.TB, lines [][]byte) *orglog.Log {
	t.Helper()
	g, err := orglog.Parse(lines[0])
	check(t, err)
	l := orglog.New(g.ID())
	check(t, l.Merge(lines...))
	return l
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Enrol enrols name in groups at now (its certificate lasts
// orgpki's machine lifetime from now) and writes its directory dir: the
// root, recovery, its certificate and key, and the issuer's CRL at now.
func (o *Org) Enrol(t testing.TB, dir, name string, now time.Time, groups ...string) *x509.Certificate {
	t.Helper()
	// The root's code for the owner's machine in groups, redeemed by the
	// machine's own entry; a name enrolled again leaves first.
	for k, m := range o.Issuer.MemberLogState().Machines {
		if m.Machine == name {
			o.logged(t, o.rootKey, orglog.OpMachineRemove, orglog.MachineRemove{Key: k}, now)
		}
	}
	cpub, code, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	ck, err := orglog.EncodeKey(cpub)
	check(t, err)
	o.logged(t, o.rootKey, orglog.OpCode, orglog.Code{Key: ck, Person: orgpki.OwnerPerson(o.Issuer.OrgID()), Names: []string{"*"}, May: orglog.Powers(), Groups: append([]string{}, groups...), Expires: now.Add(time.Hour).UTC().Format(time.RFC3339)}, now)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	check(t, err)
	mk, err := orglog.EncodeKey(key.Public())
	check(t, err)
	ch := o.Issuer.MemberLog()
	last, err := orglog.Parse(ch[len(ch)-1])
	check(t, err)
	first, err := orglog.Parse(ch[0])
	check(t, err)
	entry, err := orgpki.SignLogEntry(code, first.ID(), last.ID(), last.N, orglog.OpRedeem, orglog.Redeem{Key: mk, Machine: name}, now)
	check(t, err)
	o.Issuer.SetMovePolicy(func(string, string) error { return nil }) // the issuer's account holds m-<name>, as a token naming it did
	der, _, err := o.Issuer.EnrolByLog(orgpki.EnrolRequest{CSR: csr, Entry: entry, MachineID: "m-" + name}, now)
	check(t, err)
	host, err := o.Issuer.HostCert(der, now)
	check(t, err)
	check(t, os.MkdirAll(dir, 0o700)) // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
	write := func(file string, data []byte, mode os.FileMode) {
		check(t, os.WriteFile(filepath.Join(dir, file), data, mode))
	}
	cert := func(c []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c}) }
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	check(t, err)
	write(orgmachine.RootFile, cert(o.root.Raw), 0o600)
	write(orgmachine.RecoveryFile, cert(o.rec.Raw), 0o600)
	write(orgmachine.CertFile, slices.Concat(cert(der), cert(o.Issuer.Cert().Raw), pem.EncodeToMemory(&pem.Block{Type: orgmachine.HostCertBlock, Bytes: host})), 0o600)
	write(orgmachine.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600)
	o.dirs = append(o.dirs, dir)
	o.PublishCRL(t, now)
	c, err := x509.ParseCertificate(der)
	check(t, err)
	return c
}

// EnrolNamingNoPerson is Enrol, its leaf as nfltr v2.1.120 or before made
// it for the owner's machine: NamingNoPerson of Enrol's.
func (o *Org) EnrolNamingNoPerson(t testing.TB, dir, name string, now time.Time, groups ...string) *x509.Certificate {
	t.Helper()
	c := o.Enrol(t, dir, name, now, groups...)
	der := o.NamingNoPerson(t, c.Raw)
	host, err := o.Issuer.HostCert(der, now)
	check(t, err)
	cert := func(c []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c}) }
	check(t, os.WriteFile(filepath.Join(dir, orgmachine.CertFile), slices.Concat(cert(der), cert(o.Issuer.Cert().Raw), pem.EncodeToMemory(&pem.Block{Type: orgmachine.HostCertBlock, Bytes: host})), 0o600))
	c, err = x509.ParseCertificate(der)
	check(t, err)
	return c
}

func (o *Org) keep(line []byte) error {
	o.lines = append(o.lines, slices.Clone(line))
	return nil
}

// NamingNoPerson is the issuer's leaf der signed again naming no person,
// and the issuer's log rewritten as if it had issued that one: the leaf
// an issuer of nfltr v2.1.120 or before made for the owner's machine.
func (o *Org) NamingNoPerson(t testing.TB, der []byte) []byte {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	check(t, err)
	tmpl := *c
	tmpl.EmailAddresses = nil
	tmpl.ExtraExtensions = nil
	for _, e := range c.Extensions { // every extension as issued but the names, made again without the person
		if !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, e)
		}
	}
	out, err := x509.CreateCertificate(rand.Reader, &tmpl, o.Issuer.Cert(), c.PublicKey, o.ikey)
	check(t, err)
	digest := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	was, now := digest(der), digest(out)
	lines, head, found := make([][]byte, 0, len(o.lines)), "", false
	for _, line := range o.lines {
		var e orgpki.Entry
		check(t, json.Unmarshal(line, &e))
		if e.Digest == was {
			e.Digest, e.Person, found = now, "", true
			if bytes.Equal(e.Cert, der) {
				e.Cert = out
			}
		}
		if found {
			e.Prev = head
			line, err = json.Marshal(e)
			check(t, err)
		}
		lines = append(lines, line)
		head = digest(line)
	}
	if !found {
		t.Fatal("orgmachinetest: the issuer's log holds no such leaf")
	}
	members := o.Issuer.MemberLog()
	o.lines = nil
	iss, err := orgpki.Open(lines, o.ikey, o.keep)
	check(t, err)
	check(t, iss.TakeMemberLog(members, func([]byte) error { return nil }))
	o.Issuer, o.lines = iss, lines
	return out
}

// PublishCRL writes the issuer's CRL at now and its signed status (the
// access rules, Allow) into every machine directory (what orgenrol's push
// and the relay's status copy carry).
func (o *Org) PublishCRL(t testing.TB, now time.Time) {
	t.Helper()
	der, err := o.Issuer.CRL(now)
	check(t, err)
	st, err := o.Issuer.SignedStatus(now)
	check(t, err)
	msg, err := json.Marshal(st)
	check(t, err)
	members := append(bytes.Join(o.Issuer.MemberLog(), []byte("\n")), '\n')
	cp := o.Checkpoint(t)
	for _, d := range o.dirs {
		check(t, os.WriteFile(filepath.Join(d, orgid.CheckpointFile), cp, 0o600))
		check(t, os.WriteFile(filepath.Join(d, orgmachine.CRLFile), der, 0o600))
		check(t, os.WriteFile(filepath.Join(d, orgmachine.StatusFile), msg, 0o600))
		check(t, os.WriteFile(filepath.Join(d, orgmachine.LogFile), members, 0o600)) // the issuer's mailbox's
	}
}

// PublishStatus writes only the issuer's signed status at now into every
// machine directory: the access rules carried on (orgid.RulesLife) while
// the CRL the machines hold stays the older one.
func (o *Org) PublishStatus(t testing.TB, now time.Time) {
	t.Helper()
	st, err := o.Issuer.SignedStatus(now)
	check(t, err)
	msg, err := json.Marshal(st)
	check(t, err)
	for _, d := range o.dirs {
		check(t, os.WriteFile(filepath.Join(d, orgmachine.StatusFile), msg, 0o600))
	}
}

// Checkpoint is the root's checkpoint of the issuer's log head, signed an
// hour before the test runs (a machine with none admits
// no one), which the issuer then carries (enrolment answers).
func (o *Org) Checkpoint(t testing.TB) []byte {
	t.Helper()
	return o.CheckpointAt(t, time.Now().Add(-time.Hour))
}

// CheckpointAt is Checkpoint signed at at.
func (o *Org) CheckpointAt(t testing.TB, at time.Time) []byte {
	t.Helper()
	l, err := orgpki.PinMemberLog(o.rootKey.Public(), o.Issuer.MemberLog())
	check(t, err)
	line, err := orglog.SignCheckpoint(o.rootKey, orglog.NewCheckpoint(l, nil, orglog.Numbers{}, at.Truncate(time.Second)))
	check(t, err)
	_, err = o.Issuer.TakeCheckpoint(line)
	check(t, err)
	return line
}

// OldCheckpoint is the checkpoint a machine that runs an nfltr before
// v2.1.142 still holds after the others were updated, in the form of then,
// which only that nfltr takes: for a test between versions.
func (o *Org) OldCheckpoint(t testing.TB) []byte {
	t.Helper()
	c, err := orglog.ParseCheckpoint(o.Checkpoint(t))
	check(t, err)
	old := struct {
		V       int    `json:"v"`
		Org     string `json:"org"`
		Head    string `json:"head"`
		N       uint64 `json:"n"`
		Issuers string `json:"issuers"`
		At      string `json:"at"`
		Life    int64  `json:"life"`
		By      string `json:"by"`
		Sig     string `json:"sig,omitempty"`
	}{V: 1, Org: c.Org, Head: c.Head, N: c.N, Issuers: c.Issuers, At: c.At, Life: c.Life, By: c.By}
	b, err := json.Marshal(old)
	check(t, err)
	sum := sha256.Sum256(append([]byte("nfltr-org-checkpoint-v1\x00"), b...))
	sig, err := ecdsa.SignASN1(rand.Reader, o.rootKey, sum[:])
	check(t, err)
	old.Sig = base64.StdEncoding.EncodeToString(sig)
	b, err = json.Marshal(old)
	check(t, err)
	return b
}

// Allow makes rules the organisation's access rules, as the root signs
// them (nfltr access allow), and publishes them at now.
func (o *Org) Allow(t testing.TB, now time.Time, rules ...orgid.Rule) {
	t.Helper()
	sp, err := orgpki.SignPolicy(o.rootKey, orgid.Policy{OrgID: o.Issuer.OrgID(), Number: now.UnixNano(), Rules: rules})
	check(t, err)
	_, err = o.Issuer.TakePolicy(sp, now)
	check(t, err)
	o.PublishCRL(t, now)
}

// Revoke revokes name and publishes the new CRL.
func (o *Org) Revoke(t testing.TB, name string, now time.Time) {
	t.Helper()
	check(t, o.Issuer.Revoke(name, now))
	o.PublishCRL(t, now)
}
