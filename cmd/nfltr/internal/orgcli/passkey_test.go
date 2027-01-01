// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// Deny and revoke from a phone, end to end on a local relay
// (spec/phoneapprove
// Revoke, RevokeBound, RemovedBound, RootChained). A software P-256
// passkey signs as a phone's platform authenticator does on the page;
// the root enrols it with nfltr access approvers --enrol; the act goes to
// the issuer through the relay's drop box as nfltr access deny|revoke
// sends one. Deny refuses a pending request; revoke ends a live grant at
// the serving machine once it holds the issuer's next CRL; a removed
// passkey, a replayed act and an act the relay changed are refused; a
// dropped act changes nothing.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

const testOrigin = "https://approve.example.com"

// softPasskey is a software WebAuthn authenticator: one ES256 credential
// for the RP id approve.example.com.
type softPasskey struct{ key *ecdsa.PrivateKey }

func newSoftPasskey(t *testing.T) softPasskey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return softPasskey{k}
}

func (p softPasskey) spki(t *testing.T) string {
	der, err := x509.MarshalPKIXPublicKey(p.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func (p softPasskey) id(t *testing.T) string {
	id, err := orglog.KeyID(p.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// sign is a of organisation orgID as the page has the passkey sign it:
// navigator.credentials.get with the act's challenge, UP and UV set.
func (p softPasskey) sign(t *testing.T, orgID string, a orgpki.GrantAct, now time.Time) orgpki.GrantRequest {
	t.Helper()
	a.OrgID, a.NotAfter = orgID, now.Add(orgpki.OrderLife).UTC()
	body, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(orgid.PasskeyChallenge(body)), "origin": testOrigin})
	rp := sha256.Sum256([]byte("approve.example.com"))
	ad := append(rp[:], 0x05, 0, 0, 0, 0)
	cdh := sha256.Sum256(cd)
	sum := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return orgpki.GrantRequest{Body: body, Passkey: &orgid.PasskeyAssertion{Key: p.id(t), AuthData: ad, ClientData: cd, Sig: sig}}
}

func TestPasskeyDenyAndRevokeEndToEnd(t *testing.T) {
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	alice := h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	if code, _, errs := h.access("approvers", "db-1/web", "alice@example.com"); code != 0 {
		t.Fatalf("approvers: %s", errs)
	}
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 1 })
	phone, stranger := newSoftPasskey(t), newSoftPasskey(t)
	srv := httptest.NewServer(approvalsHandler(alice.env, time.Minute)) // a hang bound
	defer srv.Close()
	if code, out, _ := h.enrolPasskey(t, "alice@example.com", testOrigin, true, func(_ string, secret []byte) {
		post(t, srv.URL+"/api/enrol", phone.offer(t, secret, testOrigin))
	}); code != 0 || !strings.Contains(out, "Done") {
		t.Fatalf("enrol: %d %q", code, out)
	}
	bm, err := orgid.Load(filepath.Join(bob.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	org := bm.OrgID()
	send := func(r orgpki.GrantRequest) error {
		_, err := orgenrol.SendGrant(t.Context(), relay, org, r, time.Minute) // a hang bound
		if err != nil && strings.Contains(err.Error(), "void") {
			t.Fatalf("the act is void at the issuer's clock: %v", err)
		}
		return err
	}
	ask := func() orgpki.StatusGrantRequest {
		t.Helper()
		_, out, _ := bob.access("request", "db-1/web", "--for", "1h")
		id := requestID.FindStringSubmatch(out)[1]
		var st struct {
			Requests []orgpki.StatusGrantRequest `json:"requests"`
		}
		waitFor(t, "the status lists the request", func() bool {
			_, out, _ := alice.access("grants", "--json")
			_ = json.Unmarshal([]byte(out), &st)
			return strings.Contains(out, id)
		})
		for _, r := range st.Requests {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("request %s not in the status", id)
		return orgpki.StatusGrantRequest{}
	}

	// Deny: the relay drops it (nothing changes), changes it (refused: it
	// forges no signature), a stranger's passkey signs it (refused); the
	// enrolled passkey's denies, once (its replay is refused).
	r := ask()
	deny := phone.sign(t, org, orgpki.GrantAct{Act: orgpki.GrantDeny, ID: r.ID, Digest: r.Digest}, h.clock())
	if _, out, _ := alice.access("grants"); !strings.Contains(out, r.ID) {
		t.Fatal("a dropped deny changed the request")
	}
	forged := deny
	forged.Body = []byte(strings.Replace(string(deny.Body), r.ID, "r-forged-0001", 1))
	for what, a := range map[string]orgpki.GrantRequest{
		"a deny the relay changed":  forged,
		"a stranger passkey's deny": stranger.sign(t, org, orgpki.GrantAct{Act: orgpki.GrantDeny, ID: r.ID, Digest: r.Digest}, h.clock()),
	} {
		if err := send(a); !errors.Is(err, orgenrol.ErrIssuerRefused) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := send(deny); err != nil {
		t.Fatalf("the passkey's deny: %v", err)
	}
	if err := send(deny); !errors.Is(err, orgenrol.ErrIssuerRefused) {
		t.Errorf("a replayed deny: %v", err)
	}
	waitFor(t, "the denied request leaves the status", func() bool { _, out, _ := alice.access("grants"); return !strings.Contains(out, r.ID) })
	if code, _, _ := alice.access("approve", "--yes", r.ID); code == 0 {
		t.Error("a denied request approved")
	}

	// Revoke: a grant in force, db-1 admitting bob by it; the passkey
	// revokes the request; db-1 refuses it once it takes the issuer's
	// next CRL.
	r = ask()
	if code, _, errs := alice.access("approve", "--yes", r.ID); code != 0 {
		t.Fatalf("approve: %s", errs)
	}
	waitFor(t, "bob's machine holds the grant", func() bool { _, out, _ := bob.access("grants"); return strings.Contains(out, "grant ") })
	certs := memberCerts(t, bob, "web")
	dm, err := orgmachine.Open(filepath.Join(db.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		t.Fatal(err)
	}
	at := func() time.Time { return time.Now().Add(5 * time.Second) } // past the carrier's NotBefore, the issuer's clock (grantSetup)
	if _, err := dm.CheckClient(certs, []string{"web"}, at()); err != nil {
		t.Fatalf("db-1 refuses bob's grant before the revoke: %v", err)
	}
	if err := send(phone.sign(t, org, orgpki.GrantAct{Act: orgpki.GrantRevoke, ID: r.ID}, h.clock())); err != nil {
		t.Fatalf("the passkey's revoke: %v", err)
	}
	gs, _ := orgid.GrantOf(certs[2])
	waitFor(t, "the issuer's CRL lists the grant", func() bool {
		der, err := os.ReadFile(filepath.Join(h.env.dir, orgissuer.CRLFile))
		if err != nil {
			return false
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			return false
		}
		for _, e := range crl.RevokedCertificateEntries {
			if e.SerialNumber.Cmp(certs[2].SerialNumber) == 0 {
				_, err := dm.TakeCRL(der, certs[1].Raw, at())
				return err == nil
			}
		}
		return false
	})
	if _, err := dm.CheckClient(certs, []string{"web"}, at()); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("db-1 after the revoke's CRL: %v (grant %s)", err, gs.Serial)
	}

	// The root removes the passkey: its deny is refused.
	r = ask()
	if code, _, errs := h.access("approvers", "--remove-key", phone.id(t), "--lost"); code != 0 {
		t.Fatalf("remove-key: %s", errs)
	}
	if err := send(phone.sign(t, org, orgpki.GrantAct{Act: orgpki.GrantDeny, ID: r.ID, Digest: r.Digest}, h.clock())); !errors.Is(err, orgenrol.ErrIssuerRefused) {
		t.Errorf("a removed passkey's deny: %v", err)
	}
	// nfltr access revoke takes a request too: its grant leaves the status.
	if code, _, errs := alice.access("approve", "--yes", r.ID); code != 0 {
		t.Fatalf("approve: %s", errs)
	}
	waitFor(t, "bob's machine holds the grant", func() bool { _, out, _ := bob.access("grants"); return strings.Contains(out, "grant ") })
	if code, out, errs := alice.access("revoke", r.ID); code != 0 || !strings.Contains(out, "revoked") {
		t.Fatalf("revoke of a request: %d %q %s", code, out, errs)
	}
	waitFor(t, "the request's grant leaves the status", func() bool { _, out, _ := bob.access("grants"); return !strings.Contains(out, "grant ") })
}
