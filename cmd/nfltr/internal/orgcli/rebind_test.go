// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// Machine ids (m- and 26 lower-case base32 characters).
const (
	oldID = "m-oooooooooooooooooooooooooo"
	newID = "m-nnnnnnnnnnnnnnnnnnnnnnnnnn"
)

// redeem is enrol returning the answer (nil, err when refused).
func (h *harness) redeem(tok, cn string) (*x509.Certificate, error) {
	h.t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		h.t.Fatal(err)
	}
	if c, err := h.redeemCode(tok, cn, key, csr); err != errNotCode {
		return c, err
	}
	req, err := orgpki.NewEnrolRequest(tok, csr)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.enrolReq(req)
}

func (h *harness) enrolReq(req orgpki.EnrolRequest) (*x509.Certificate, error) {
	h.t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		h.t.Fatal(err)
	}
	der, err := iss.Enrol(req, h.clock())
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// newRebindOrg: an organisation with web-1 enrolled under oldID, made
// before the member log: its issuer sequences no member log (a rebind token's
// new key is the issuer's word, which a log refuses; under a log a machine
// joins again with a new code).
func newRebindOrg(t *testing.T) *harness {
	h := newHarness(t)
	h.ok("init", "--groups", "web,db", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	if err := os.Remove(filepath.Join(h.env.dir, orgissuer.MemberLogFile)); err != nil {
		t.Fatal(err)
	}
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "db", "--machine-id", oldID)), "web-1")
	return h
}

// nfltr org token --rebind: a token for an enrolled name and a new id,
// whose redemption certifies the name (its groups kept) under the new id;
// the flag rules and the issuer's refusals exit 1 or 2.
func TestTokenRebind(t *testing.T) {
	h := newRebindOrg(t)
	for _, args := range [][]string{
		{"token", "--rebind", "web-1"},
		{"token", "--rebind", "web-1", "--machine-id", newID, "--group", "web"},
		{"token", "--rebind", "web-1", "--machine-id", newID, "--name", "web-2"},
	} {
		if code, _, _ := h.run("", args...); code != 2 {
			t.Fatalf("%v: exit %d, want 2 (usage)", args, code)
		}
	}
	for _, args := range [][]string{
		{"token", "--rebind", "web-2", "--machine-id", newID},
		{"token", "--rebind", "web-1", "--machine-id", oldID},
	} {
		if code, _, _ := h.run("", args...); code != 1 {
			t.Fatalf("%v: exit %d, want 1 (refused)", args, code)
		}
	}
	c, err := h.redeem(strings.TrimSpace(h.ok("token", "--rebind", "web-1", "--machine-id", newID)), "web-1")
	if err != nil {
		t.Fatal(err)
	}
	if orgid.MachineID(c) != newID || c.Subject.CommonName != "web-1" || !slices.Equal(c.Subject.OrganizationalUnit, []string{"db"}) {
		t.Fatalf("rebound certificate: id %s, name %s, groups %v", orgid.MachineID(c), c.Subject.CommonName, c.Subject.OrganizationalUnit)
	}
	if out := h.logFile(); !strings.Contains(out, `"act":"rebound"`) {
		t.Fatalf("the log has no rebound entry:\n%s", out)
	}
}

// A rebind request whose CSR the token does not MAC (the relay's key
// under the token) is refused.
func TestRebindRefusesARequestTheTokenDoesNotMAC(t *testing.T) {
	h := newRebindOrg(t)
	h.setNow(h.clock().Add(time.Minute))
	tok := strings.TrimSpace(h.ok("token", "--rebind", "web-1", "--machine-id", newID))
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "web-1"}}, key)
	req, err := orgpki.NewEnrolRequest(tok, csr)
	if err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	req.CSR, _ = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "web-1"}}, other) // the relay's key under the token's MAC
	if _, err := h.enrolReq(req); !errors.Is(err, orgpki.ErrRefused) {
		t.Fatalf("a rebind request the token does not MAC: %v, want refused", err)
	}
}
