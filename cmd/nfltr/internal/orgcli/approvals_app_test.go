// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The nfltr phone app as an approver
// (spec/phoneapprove ScopedOnly, SingleUse): nfltr access approvers
// --enrol PERSON --origin URL --scope WHERE/SERVICE takes the app's key
// (an offer with no RP id) only with a scope of places the person
// approves; the app's ECDSA-signed approve and revoke reach the issuer
// through the approvals page's API, db-1 admits by the approval, and an
// act outside the scope is refused with the command that fixes it.

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// appOffer is what the app posts to /api/enrol: its key, no RP id.
func (p softPasskey) appOffer(t *testing.T, secret []byte, origin string) map[string]any {
	return map[string]any{"id": orgpki.KeyOfferID(secret), "key": p.spki(t), "rp_id": "", "origin": origin, "mac": orgpki.KeyOfferMAC(secret, p.spki(t), "", origin)}
}

// appSign is a of orgID as the app signs it: SHA256withECDSA over the
// act's prefix and body (the Android Keystore's), no WebAuthn.
func (p softPasskey) appSign(t *testing.T, orgID string, a orgpki.GrantAct, now time.Time) orgpki.GrantRequest {
	t.Helper()
	a.OrgID, a.NotAfter = orgID, now.Add(orgpki.OrderLife).UTC()
	body, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, orgid.PasskeyChallenge(body))
	if err != nil {
		t.Fatal(err)
	}
	return orgpki.GrantRequest{Body: body, Passkey: &orgid.PasskeyAssertion{Key: p.id(t), Sig: sig}}
}

func TestApprovalsAppKeyScoped(t *testing.T) {
	h, relay := grantSetup(t)
	db := h.joinPerson(t, relay, "db-1", "")
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	h.joinPerson(t, relay, "alice-mac", "alice@example.com")
	for _, svc := range []string{"db-1/web", "db-1/ssh"} {
		if code, _, errs := h.access("approvers", svc, "alice@example.com"); code != 0 {
			t.Fatalf("approvers %s: %s", svc, errs)
		}
	}
	waitFor(t, "the status carries the approvers", func() bool { return len(relay.policyOf(t).Approvers) == 2 })
	srv := httptest.NewServer(approvalsHandler(db.env, time.Minute)) // a hang bound
	defer srv.Close()
	var token string
	enrol := func(app softPasskey, scope ...string) (int, string, string) {
		args := []string{"approvers", "--enrol", "alice@example.com", "--origin", testOrigin, "--wait", "20s"}
		for _, s := range scope {
			args = append(args, "--scope", s)
		}
		return h.enrolWith(t, args, testOrigin, true, func(_ string, secret []byte) {
			_, ans := post(t, srv.URL+"/api/enrol", app.appOffer(t, secret, testOrigin))
			token, _ = ans["read_token"].(string)
		})
	}

	// Refused before any link, nothing signed: no scope while alice
	// approves two services (the command naming both), or bob none; a
	// scope of a service alice does not approve.
	if code, _, errs := h.access("approvers", "--enrol", "alice@example.com", "--origin", testOrigin); code != 2 || !strings.Contains(errs, "nothing was signed: run nfltr access approvers --enrol alice@example.com --origin "+testOrigin+" --scope machine:db-1/web --scope machine:db-1/ssh") || strings.Contains(errs, "#enrol=") {
		t.Errorf("no scope, two services: exit %d %q", code, errs)
	}
	if code, _, errs := h.access("approvers", "--enrol", "bob@example.com", "--origin", testOrigin); code == 0 || !strings.Contains(errs, "nothing was signed: first run nfltr access approvers WHERE/SERVICE bob@example.com") || strings.Contains(errs, "#enrol=") {
		t.Errorf("no scope, no service: exit %d %q", code, errs)
	}
	if code, _, errs := h.access("approvers", "--enrol", "alice@example.com", "--origin", testOrigin, "--scope", "db-1/pg"); code == 0 || !strings.Contains(errs, "first run nfltr access approvers db-1/pg alice@example.com") || strings.Contains(errs, "#enrol=") {
		t.Errorf("a scope alice does not approve: exit %d %q", code, errs)
	}
	if code, _, _ := h.access("approvers", "--remove-key", "x", "--scope", "db-1/web"); code != 2 {
		t.Errorf("--remove-key with --scope: exit %d, want a usage refusal", code)
	}
	app := newSoftPasskey(t)
	code, out, asked := enrol(app, "db-1/web")
	if code != 0 || !strings.Contains(asked, app.id(t)[0:4]) || !strings.Contains(out, "machine:db-1/web only") || !strings.Contains(out, "Next: alice@example.com opens") {
		t.Fatalf("enrol the app's key: exit %d %q, asked %q", code, out, asked)
	}

	dm, err := orgmachine.Open(filepath.Join(db.env.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		t.Fatal(err)
	}
	status := func() (st struct {
		OrgID    string                      `json:"org_id"`
		Requests []orgpki.StatusGrantRequest `json:"requests"`
		Grants   []orgpki.StatusGrant        `json:"grants"`
	}) {
		t.Helper()
		res := getStatus(t, srv.URL, token) // the app reads the list with its read token
		defer res.Body.Close()
		if err := json.NewDecoder(res.Body).Decode(&st); err != nil || res.StatusCode != 200 {
			t.Fatalf("the status: %d %v", res.StatusCode, err)
		}
		return st
	}
	ask := func(svc string) orgpki.StatusGrantRequest {
		t.Helper()
		_, out, _ := bob.access("request", svc, "--for", "1h")
		id := requestID.FindStringSubmatch(out)[1]
		var r orgpki.StatusGrantRequest
		waitFor(t, "the status lists the request", func() bool {
			for _, x := range status().Requests {
				if x.ID == id {
					r = x
					return true
				}
			}
			return false
		})
		return r
	}
	org := status().OrgID

	// Outside its scope: refused, the refusal names --scope.
	r := ask("db-1/ssh")
	act := orgpki.GrantAct{Act: orgpki.GrantApprove, ID: r.ID, Digest: r.Digest, Who: r.Who, Where: r.Where, Service: r.Service, Until: time.Now().Add(time.Hour)}
	if code, ans := post(t, srv.URL+"/api/act", app.appSign(t, org, act, h.clock())); code != http.StatusConflict || !strings.Contains(ans["refused"].(string), "--scope machine:db-1/ssh") {
		t.Errorf("an approval out of scope: %d %v", code, ans)
	}

	// In scope: the issuer signs, db-1 admits bob; the replay is refused.
	r = ask("db-1/web")
	act = orgpki.GrantAct{Act: orgpki.GrantApprove, ID: r.ID, Digest: r.Digest, Who: r.Who, Where: r.Where, Service: r.Service, Until: time.Now().Add(time.Hour)}
	approval := app.appSign(t, org, act, h.clock())
	if code, ans := post(t, srv.URL+"/api/act", approval); code != 200 || ans["answer"] == nil {
		t.Fatalf("the app's approval: %d %v", code, ans)
	}
	if code, ans := post(t, srv.URL+"/api/act", approval); code != http.StatusConflict || !strings.Contains(ans["refused"].(string), "answered already") {
		t.Errorf("a replayed approval (single-use): %d %v", code, ans)
	}
	waitFor(t, "bob's machine holds the grant", func() bool { _, out, _ := bob.access("grants"); return strings.Contains(out, "grant ") })
	if _, err := dm.TakeSequenced(h.memberLines(t), h.memberCheckpoint(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := dm.CheckClient(memberCerts(t, bob, "web"), []string{"web"}, time.Now().Add(5*time.Second)); err != nil {
		t.Fatalf("db-1 refuses the grant the app approved: %v", err)
	}
	if code, ans := post(t, srv.URL+"/api/act", app.appSign(t, org, orgpki.GrantAct{Act: orgpki.GrantRevoke, ID: r.ID}, h.clock())); code != 200 {
		t.Fatalf("the app's revoke: %d %v", code, ans)
	}
	waitFor(t, "the revoked grant leaves the status", func() bool { return len(status().Grants) == 0 })
}
