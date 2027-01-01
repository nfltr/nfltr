// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// passStepOf is one signed step from alice to bob for crm/web, as
// client/orgid/testdata/pass_vectors.json fixes its bytes.
func passStepOf(t *testing.T, orgID string, alice, bob member, at time.Time) []byte {
	t.Helper()
	key, err := orglog.KeyID(bob.cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Appendf(nil, `{"org_id":%q,"id":"p-00112233445566778899aabbccddeeff","who":"person:bob@acme.com","where":"machine:crm","service":"web","key":%q,"at":%q,"nb":%q}`,
		orgID, key, at.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339))
	raw, err := json.Marshal([]orgid.SignedAct{{Body: body, Sig: ed25519.Sign(alice.key.(ed25519.PrivateKey), append([]byte("nfltr-org-pass-v1\x00"), body...)), Cert: alice.cert.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Access that alice passed on to bob is judged alike whether the issuer or
// the hosted signer renewed either's certificate: each is a member, alice's
// rule counts, and what refuses it is that no rule lets its holder pass it
// on. Without her rule it is refused for that.
func TestAPassAcrossCertificateForms(t *testing.T) {
	t.Parallel()
	for _, ruled := range []bool{true, false} {
		for _, aliceHosted := range []bool{false, true} {
			for _, bobHosted := range []bool{false, true} {
				t.Run(fmt.Sprintf("rule %v, giver hosted %v, holder hosted %v", ruled, aliceHosted, bobHosted), func(t *testing.T) {
					t.Parallel()
					h := newHostedOrg(t)
					o := &grantOrg{org: h.org}
					o.alice, o.bob = o.member(t, "alice-mac", "alice@acme.com", "web"), o.member(t, "bob-mac", "bob@acme.com", "web")
					who, want := "person:carol@acme.com", "whoever gave the pass has no access here now"
					if ruled {
						who, want = "person:alice@acme.com", "cannot be passed on"
					}
					sp, err := SignPolicy(h.root, orgid.Policy{OrgID: h.iss.OrgID(), Number: 1, Rules: []orgid.Rule{{Who: who, Where: "machine:crm", Service: "web"}}})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := h.iss.TakePolicy(sp, t0); err != nil {
						t.Fatal(err)
					}
					h.takeVersion(t, h.version(t, t0))
					h.takeCRL(t, t0)
					h.stamp(t, t0, t0)
					var r orgid.Rules
					if !aliceHosted { // else the issuer is off: her rule is the version's
						h.status(t, &r, t0)
					}
					alice, bob, at := o.alice, o.bob, t0.Add(time.Minute)
					certs := []*x509.Certificate{bob.cert, h.iss.Cert()}
					if aliceHosted {
						alice.cert = h.renewKeep(t, alice.cert, at)
					}
					if bobHosted { // a hosted member presents its leaf alone (orgid.Chain)
						bob.cert = h.renewKeep(t, bob.cert, at)
						certs = []*x509.Certificate{bob.cert}
					}
					raw := passStepOf(t, h.iss.OrgID(), alice, bob, at)
					u := &url.URL{Scheme: "nfltr", Host: orgid.Domain(h.iss.OrgID()), Path: "/pass/p-00112233445566778899aabbccddeeff",
						RawQuery: url.Values{"chain": {base64.RawURLEncoding.EncodeToString(raw)}}.Encode()}
					tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: at, NotAfter: at.Add(time.Hour), URIs: []*url.URL{u}}
					der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, bob.cert.PublicKey, bob.key)
					if err != nil {
						t.Fatal(err)
					}
					_, err = orgid.AdmitClient(h.ver, &r, append(certs, parse(t, der)), orgid.Checked{Name: "crm", Groups: []string{"db"}}, []string{"web"}, at)
					refusedFor(t, err, want)
				})
			}
		}
	}
}
