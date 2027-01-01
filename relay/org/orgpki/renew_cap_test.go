// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
)

// maxOrgCRL is what the relay's copy of the CRL takes
// (client/mailboxclient orgcrl.go).
const maxOrgCRL = 64 << 10

// restart is the issuer's process started again on its log.
func (o *org) restart(t *testing.T) {
	t.Helper()
	iss, err := Open(o.lines, o.iss.key, o.sink)
	if err != nil {
		t.Fatal(err)
	}
	o.iss = iss
}

// A machine that asks for certificate after certificate before its removal
// is refused at maxLive, so the CRL that revokes it still fits the relay's
// copy; it is certified again once its certificates ended, another machine
// all the while, and the owner may still rebind the name (Enrol.tla
// RenewalsBounded, mutant renew-unbounded).
func TestAMachinesRenewalsNeverOutgrowTheCRL(t *testing.T) {
	t.Parallel()
	for _, then := range []string{"revoked", "waits", "rebound"} {
		o := newOrg(t)
		cert, key := o.enrol(t, "web-1", "web")
		other, otherKey := o.enrol(t, "web-2", "web")
		at := t0.Add(time.Minute)
		o.iss.SetMovePolicy(func(string, string) error { return nil })
		var full error
		newest, newestKey := cert, key
		for n := 0; full == nil; n++ {
			if n > 1500 {
				t.Fatal("1500 renewals of one machine answered")
			}
			k := newKey(t)
			var der []byte
			if der, full = o.iss.Renew(NewRenewRequest(cert.Raw, key, csr(t, k, "web-1")), at); full == nil {
				newest, newestKey = parse(t, der), k
			}
		}
		if n := len(o.iss.names["web-1"].serials); n != maxLive {
			t.Fatalf("refused holding %d certificates, want %d", n, maxLive)
		}
		if !errors.Is(full, ErrRefused) || !strings.Contains(full.Error(), "nfltr machines revoke web-1") {
			t.Fatalf("the refusal does not say what to do: %v", full)
		}
		if _, err := o.iss.Renew(NewMoveRequest(cert.Raw, key, csr(t, newKey(t), "web-1"), "m-new"), at); !errors.Is(err, ErrRefused) {
			t.Fatalf("a move asked by the machine gets it one more certificate: %v", err)
		}
		if _, err := o.iss.Renew(NewRenewRequest(other.Raw, otherKey, csr(t, newKey(t), "web-2")), at); err != nil {
			t.Fatalf("another machine is refused: %v", err)
		}
		switch then {
		case "revoked":
			if err := o.iss.Revoke("web-1", at); err != nil {
				t.Fatal(err)
			}
			der, err := o.iss.CRL(at)
			if err != nil {
				t.Fatal(err)
			}
			l, err := x509.ParseRevocationList(der)
			if err != nil {
				t.Fatal(err)
			}
			msg, err := json.Marshal(orgid.CRLMessage{CRL: der, Issuer: o.iss.Cert().Raw})
			if err != nil {
				t.Fatal(err)
			}
			if len(l.RevokedCertificateEntries) != maxLive || len(msg)*9 > maxOrgCRL {
				t.Errorf("the CRL lists %d certificates in %d bytes, want all %d in at most a ninth of the %d the relay's copy takes", len(l.RevokedCertificateEntries), len(msg), maxLive, maxOrgCRL)
			}
		case "waits":
			end := cert.NotAfter.Add(ClockSkew) // the first one's: a minute before the others'
			req := NewRenewRequest(newest.Raw, newestKey, csr(t, newKey(t), "web-1"))
			if !strings.Contains(full.Error(), end.UTC().Format(time.RFC3339)) {
				t.Errorf("the refusal names not when it ends (%s): %v", end, full)
			}
			o.restart(t) // the log alone keeps the count
			if _, err := o.iss.Renew(req, end.Add(-time.Second)); !errors.Is(err, ErrRefused) {
				t.Errorf("a second before: %v", err)
			}
			if _, err := o.iss.Renew(req, end); err != nil {
				t.Errorf("not certified again at the time the refusal names: %v", err)
			}
		case "rebound":
			tok, err := o.iss.MakeRebindToken("web-1", "m-new", time.Hour, at)
			if err != nil {
				t.Fatal(err)
			}
			er, err := NewEnrolRequest(tok, csr(t, newKey(t), "web-1"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := o.iss.Enrol(er, at); err != nil {
				t.Errorf("the owner's rebind is refused: %v", err)
			}
		}
	}
}

// A machine asks again while the issuer is out of reach, about a hundred
// times in a day; the issuer reads them all at once when it is back. They
// are one certificate, not a hundred (Enrol.tla AnswerAgain); after what
// changes the answer it is a new one.
func TestAnOutagesRetriesAreOneCertificate(t *testing.T) {
	t.Parallel()
	at := t0.Add(time.Hour)
	for what, change := range map[string]func(t *testing.T, o *org) (time.Time, bool){
		"nothing":                  func(*testing.T, *org) (time.Time, bool) { return at, true },
		"nearly half its life":     func(*testing.T, *org) (time.Time, bool) { return at.Add(MachineLife/2 - time.Second), true },
		"half its life":            func(*testing.T, *org) (time.Time, bool) { return at.Add(MachineLife / 2), false },
		"the issuer started again": func(t *testing.T, o *org) (time.Time, bool) { o.restart(t); return at, false },
		"a move order's groups": func(t *testing.T, o *org) (time.Time, bool) {
			c := parse(t, o.iss.names["web-1"].answered.der)
			if _, err := o.iss.ApplyOrder(o.moveOrder(t, "web-1", c, []string{"db"}, at), at); err != nil {
				t.Fatal(err)
			}
			return at, false
		},
		"another issuer certificate": func(_ *testing.T, o *org) (time.Time, bool) { c := *o.iss.cert; o.iss.cert = &c; return at, false },
	} {
		o := newOrg(t)
		cert, key := o.enrol(t, "web-1", "web")
		req := NewRenewRequest(cert.Raw, key, csr(t, newKey(t), "web-1"))
		first, err := o.iss.Renew(req, at)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 * maxLive {
			der, err := o.iss.Renew(req, at)
			if err != nil || !bytes.Equal(der, first) {
				t.Fatalf("the same request again: %v, another certificate %v", err, !bytes.Equal(der, first))
			}
		}
		if n := len(o.iss.names["web-1"].serials); n != 2 {
			t.Fatalf("the name holds %d certificates, want its first and the answer", n)
		}
		when, same := change(t, o)
		der, err := o.iss.Renew(req, when)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if bytes.Equal(der, first) != same {
			t.Errorf("%s: the same certificate again %v, want %v", what, !same, same)
		}
		if der, err := o.iss.Renew(NewRenewRequest(cert.Raw, key, csr(t, newKey(t), "web-1")), when); err != nil || bytes.Equal(der, first) {
			t.Errorf("%s: another key: %v, the same certificate %v", what, err, bytes.Equal(der, first))
		}
	}
}

// An answer that ends no later than the certificate it renews (the
// issuer's clock was behind) is not given again: the machine refuses it,
// and would for half its life.
func TestAnAnswerTheMachineRefusesIsNotGivenAgain(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	cert, key := o.enrol(t, "web-1", "web")
	req := NewRenewRequest(cert.Raw, key, csr(t, key, "web-1"))
	if _, err := o.iss.Renew(req, t0.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	der, err := o.iss.Renew(req, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if c := parse(t, der); !c.NotAfter.After(cert.NotAfter) {
		t.Errorf("the answer ends %s, the certificate held %s", c.NotAfter, cert.NotAfter)
	}
}

// A revoked machine that asks the same again gets nothing.
func TestARevokedMachinesRepeatIsRefused(t *testing.T) {
	t.Parallel()
	o := newOrg(t)
	cert, key := o.enrol(t, "web-1", "web")
	req := NewRenewRequest(cert.Raw, key, csr(t, newKey(t), "web-1"))
	if _, err := o.iss.Renew(req, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := o.iss.Revoke("web-1", t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.Renew(req, t0.Add(3*time.Minute)); !errors.Is(err, ErrRefused) {
		t.Errorf("answered: %v", err)
	}
}
