// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// With the issuer off, a hosted organisation's members renew through the
// relay one by one (from half their certificate's life), so for hours an
// approver and a requester hold different certificate forms: one the
// issuer signed, the other the hosted signer. An approval admits in every
// combination, hour by hour, for as long as both certificates and the
// issuer's list last.
func TestApprovalAcrossCertificateForms(t *testing.T) {
	t.Parallel()
	for _, signerHosted := range []bool{false, true} {
		for _, bobHosted := range []bool{false, true} {
			t.Run(fmt.Sprintf("signer hosted %v, requester hosted %v", signerHosted, bobHosted), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					time.Sleep(time.Until(t0))
					h, o := newHostedGrantOrg(t)
					last, err := o.iss.CRL(t0) // the issuer's last list, before it goes off
					if err != nil {
						t.Fatal(err)
					}
					var refused []string
					for time.Sleep(12 * time.Hour); time.Now().Before(t0.Add(24 * time.Hour)); time.Sleep(time.Hour) {
						at := time.Now()
						if err := h.ver.TakeStamp(h.stampOver(t, h.delegate, last, h.iss.Cert().Raw, at), at); err != nil {
							t.Fatal(err)
						}
						alice, bob := o.alice, o.bob
						certs := []*x509.Certificate{bob.cert, h.iss.Cert()}
						if signerHosted {
							alice.cert = h.renewKeep(t, alice.cert, at)
						}
						if bobHosted { // a hosted member presents its leaf alone (orgid.Chain)
							bob.cert = h.renewKeep(t, bob.cert, at)
							certs = []*x509.Certificate{bob.cert}
						}
						certs = append(certs, directCarrier(t, o, alice, bob, at))
						self := orgid.Checked{Name: "crm", Groups: []string{"db"}}
						if _, err := orgid.AdmitClient(o.ver, &orgid.Rules{}, certs, self, []string{"web"}, at); err != nil {
							refused = append(refused, fmt.Sprintf("%s: %v", at.Sub(t0), err))
						}
					}
					if len(refused) > 0 {
						t.Fatalf("alice's approval of bob's request refused at %d of 12 hours: %q", len(refused), refused)
					}
				})
			})
		}
	}
}

// newHostedGrantOrg is a hosted organisation whose log names alice the
// approver of crm/web.
func newHostedGrantOrg(t *testing.T) (*hostedOrg, *grantOrg) {
	t.Helper()
	h := newHostedOrg(t)
	o := &grantOrg{org: h.org}
	o.alice, o.bob, o.crm = o.member(t, "alice-mac", "alice@acme.com", "web"), o.member(t, "bob-mac", "bob@acme.com", "web"), o.member(t, "crm", "", "db")
	o.approvers(t, 1, "alice@acme.com")
	h.takeVersion(t, h.version(t, t0))
	return h, o
}

// A requester the hosted signer renewed is held to what any other is: its
// grant is refused once the newest list names it or its approver's
// machine, and once that list lapsed, though the hosted signer still
// stamps it (Grant.tla RevokeBound, ValidKeyOnly).
func TestHostedRequestersGrantFailsClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		after      time.Duration
		revoke     func(t *testing.T, o *grantOrg, at time.Time)
	}{
		{"the grant revoked", "was revoked", 13 * time.Hour, func(t *testing.T, o *grantOrg, at time.Time) {
			if _, err := o.act(t, &o.alice, GrantAct{Act: GrantRevoke, ID: "req-00000001"}, at); err != nil {
				t.Fatal(err)
			}
		}},
		{"the approver's machine revoked", "is not valid now", 13 * time.Hour, func(t *testing.T, o *grantOrg, at time.Time) {
			if err := o.iss.Revoke("alice-mac", at); err != nil {
				t.Fatal(err)
			}
		}},
		{"the list lapsed", "the revocation list lapsed", 25 * time.Hour, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, o := newHostedGrantOrg(t)
			at := t0.Add(tc.after)
			alice, bob := o.alice, o.bob
			alice.cert, bob.cert = h.renewKeep(t, alice.cert, at), h.renewKeep(t, bob.cert, at)
			carrier := directCarrier(t, o, alice, bob, at)
			crlAt := t0
			if tc.revoke != nil {
				if _, err := o.act(t, &o.bob, GrantAct{Act: GrantAsk, ID: "req-00000001", Where: "machine:crm", Service: "web", ForS: 3600}, at); err != nil {
					t.Fatal(err)
				}
				tc.revoke(t, o, at)
				crlAt = at
			}
			h.stamp(t, crlAt, at)
			_, err := orgid.AdmitClient(o.ver, &orgid.Rules{}, []*x509.Certificate{bob.cert, carrier}, orgid.Checked{Name: "crm", Groups: []string{"db"}}, []string{"web"}, at)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want a refusal saying %q", err, tc.want)
			}
		})
	}
}

// A grant the issuer signed before it went off admits its requester after
// the hosted signer renewed them: the carrier is checked through the
// issuer whose list the serving machine holds.
func TestIssuersGrantAdmitsARequesterRenewedSince(t *testing.T) {
	t.Parallel()
	h, o := newHostedGrantOrg(t)
	r := o.ask(t, "req-00000001", 20*time.Hour, t0)
	ans, err := o.act(t, &o.alice, GrantAct{Act: GrantApprove, ID: r.ID, Digest: r.Digest}, t0)
	if err != nil {
		t.Fatal(err)
	}
	g := o.grantCert(t, ans.Serial, t0)
	at := t0.Add(13 * time.Hour)
	h.stamp(t, t0, at)
	bob := h.renewKeep(t, o.bob.cert, at)
	if _, err := orgid.AdmitClient(o.ver, &orgid.Rules{}, []*x509.Certificate{bob, g}, orgid.Checked{Name: "crm", Groups: []string{"db"}}, []string{"web"}, at); err != nil {
		t.Fatalf("bob's grant after his hosted renewal: %v", err)
	}
}

// directCarrier is bob's carrier of a direct grant alice signed at at, for
// crm/web and an hour.
func directCarrier(t *testing.T, o *grantOrg, alice, bob member, at time.Time) *x509.Certificate {
	t.Helper()
	req, err := SignGrant(GrantAct{OrgID: o.iss.OrgID(), Act: GrantAsk, ID: "req-00000001", Where: "machine:crm", Service: "web", ForS: 3600}, bob.key, bob.cert.Raw, at)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(req.Body)
	bk, err := orglog.KeyID(bob.cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := SignGrant(GrantAct{OrgID: o.iss.OrgID(), Act: GrantApprove, ID: "req-00000001", Digest: hex.EncodeToString(sum[:]), Who: "person:bob@acme.com",
		Where: "machine:crm", Service: "web", Key: bk, NB: at, Until: at.Add(time.Hour)}, alice.key, alice.cert.Raw, at)
	if err != nil {
		t.Fatal(err)
	}
	sa.Req, _ = json.Marshal(req)
	raw, _ := json.Marshal(sa)
	c, err := orgid.DirectCarrier(raw, bob.cert, bob.key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
