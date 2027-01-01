// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// nfltr org issuer revoke: the root's CRL of issuers lists every
// certificate of the key (the original and its renewal), kept in the
// issuer directory and published beside the root the relay holds; the
// root renews that issuer no more (OrgHosted.tla Renew), and a key that is
// not the organisation's signs nothing.
func TestIssuerRevoke(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", h.tmp+"/recovery.key")
	h.setNow(h.clock().Add(time.Hour))
	h.ok("issuer", "renew")
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	fp := orgid.KeyFingerprint(iss.Cert().PublicKey)
	if _, out, _ := h.run("", "status"); !strings.Contains(out, "\nissuer key "+fp+" ") { // exit 1: no process serves the issuer
		t.Fatalf("nfltr org status does not name the issuer key: %q", out)
	}
	relay := &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return relay, nil }
	box := orgpki.RootMailbox(mustOrgID(t, iss.Root()))
	seed, _ := json.Marshal(orgpki.RootMessage{Root: iss.Root().Raw, Recovery: iss.Recovery().Raw})
	if _, err := relay.Append(context.Background(), box, seed, mailboxclient.AppendOptions{ReplaceKey: "current"}); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := h.run("", "issuer", "revoke", "sha256:nope"); code != 1 || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("another key: exit %d %q", code, errs)
	}
	if out := h.ok("issuer", "revoke", fp); !strings.Contains(out, "published beside the root") {
		t.Fatalf("not published: %q", out)
	}
	s, err = orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	der, err := s.ReadIssuers()
	s.Unlock()
	if err != nil || der == nil {
		t.Fatalf("no CRL of issuers kept: %v", err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	var rm orgpki.RootMessage
	if err := json.Unmarshal(relay.boxes[box][len(relay.boxes[box])-1].Payload, &rm); err != nil || !bytes.Equal(rm.Issuers, der) || !bytes.Equal(rm.Root, iss.Root().Raw) {
		t.Fatalf("the relay's root message does not carry the CRL of issuers beside the root: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 2 || crl.Number.Int64() != 1 {
		t.Fatalf("CRL of issuers number %v, %d entries, want 1 and 2 (the issuer and its renewal)", crl.Number, len(crl.RevokedCertificateEntries))
	}
	if code, _, errs := h.run("", "issuer", "renew"); code != 1 || !strings.Contains(errs, "revoked this issuer") {
		t.Fatalf("renewing the revoked issuer: exit %d %q", code, errs)
	}
}

// eofRelay ends every pull with EOF: a relay connection cut under the
// read (make smoke-test-demo row 19).
type eofRelay struct{ *moveRelay }

func (eofRelay) Pull(context.Context, string, uint64, int, time.Duration) ([]mailboxmsg.Envelope, string, error) {
	return nil, "", io.EOF
}

// A revoke whose publish fails exits 1 and says what was not published;
// the CRL of issuers is kept, so nfltr up or a second run
// publishes it (it exited 0).
func TestIssuerRevokeNotPublishedFails(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", h.tmp+"/recovery.key")
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return eofRelay{}, nil }
	code, out, errs := h.run("", "issuer", "revoke", orgid.KeyFingerprint(iss.Cert().PublicKey))
	if code != 1 || !strings.Contains(errs, "revoked by the root") || !strings.Contains(errs, "NOT published") || !strings.Contains(errs, "EOF") {
		t.Fatalf("a revoke the relay did not take: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	s, err = orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	der, err := s.ReadIssuers()
	s.Unlock()
	if err != nil || der == nil {
		t.Fatalf("the CRL of issuers is not kept for nfltr up: %v", err)
	}
}

func mustOrgID(t *testing.T, root *x509.Certificate) string {
	t.Helper()
	id, err := orgid.OrgIDOfRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The root's machine keeps every issuer certificate it signs for a remote
// renewal, so its revoke lists the one the issuer's machine now presents
// (OrgHosted.tla Renew, mutant sign-forgets); a renewal carries the root's
// CRL of issuers re-signed to the new delegation's end, which both
// machines keep (RootCRLCurrent).
func TestRemoteRenewalKeptAndIssuersResigned(t *testing.T) {
	old, nw := newHarness(t), newHarness(t)
	root := old.initRoot("--groups", "web", "--recovery-out", filepath.Join(old.tmp, "rec.key"))
	_, out, _ := nw.run("", "move", "receive", "--root", root, "--from", os.DevNull)
	file := filepath.Join(old.tmp, "move.bundle")
	old.run("", "move", "send", "--to", strings.Fields(out)[2], "--out", file)
	nw.ok("move", "receive", "--root", root, "--from", file)

	held := func(h *harness) (*x509.RevocationList, *orgpki.Pins) {
		t.Helper()
		s, err := orgissuer.Lock(h.env.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Unlock()
		lines, err := s.Lines()
		if err != nil {
			t.Fatal(err)
		}
		pins, err := orgpki.ReadPins(lines)
		if err != nil {
			t.Fatal(err)
		}
		der, err := s.ReadIssuers()
		if err != nil || der == nil {
			return nil, &pins
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		return crl, &pins
	}
	// The root's machine holds a CRL of issuers (an earlier revoke of
	// another issuer stands in): number 1, listing none of this one.
	_, pins := held(old)
	signer, err := old.keys.Open(pins.RootLabel, pins.Root.PublicKey, "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := orgpki.SignIssuerCRL(pins.Root, signer, nil, nil, old.clock())
	if err != nil {
		t.Fatal(err)
	}
	s, err := orgissuer.Lock(old.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	err = s.WriteIssuers(first)
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	nw.setNow(nw.clock().Add(24 * time.Hour))
	old.setNow(nw.clock())
	req, ans := filepath.Join(nw.tmp, "req.json"), filepath.Join(nw.tmp, "ans.json")
	nw.ok("issuer", "renew", "--request-out", req)
	old.ok("issuer", "sign", "--request", req, "--answer-out", ans)
	nw.ok("issuer", "renew", "--answer", ans)
	s, err = orgissuer.Lock(nw.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []*harness{old, nw} {
		crl, _ := held(h)
		if crl == nil || crl.Number.Int64() != 2 || crl.NextUpdate.Before(iss.Cert().NotAfter) {
			t.Fatalf("the renewal did not carry the CRL of issuers re-signed to the new certificate's end (%s): %+v", iss.Cert().NotAfter, crl)
		}
	}

	if code, _, errs := old.run("", "issuer", "revoke", orgid.KeyFingerprint(iss.Cert().PublicKey)); code != 1 || !strings.Contains(errs, "NOT published") { // no relay holds the root here
		t.Fatalf("revoke with no root in the relay: exit %d %q", code, errs)
	}
	crl, _ := held(old)
	listed := false
	for _, e := range crl.RevokedCertificateEntries {
		listed = listed || e.SerialNumber.Cmp(iss.Cert().SerialNumber) == 0
	}
	if !listed {
		t.Fatal("the root's revoke does not list the certificate it signed for the remote renewal")
	}
}
