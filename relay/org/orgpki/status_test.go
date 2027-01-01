// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
)

// The issuer's signed status (status.go; spec/orgmove/OrgDash.tla,
// spec/proverif/orgdash.pv).

// It lists the members with their newest serial and its key (what nfltr
// org init on the root's machine carries into the member log) and the
// unused tokens, never a token's secret, and a pinned reader takes it.
func TestSignedStatusListsMembersAndTokens(t *testing.T) {
	o := newOrg(t)
	web, _ := o.enrol(t, "web-1", "web")
	tok, err := o.iss.MakeToken("db-1", []string{"db"}, "m-db-1", time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.iss.Revoke("web-1", t0); err != nil {
		t.Fatal(err)
	}
	s, err := o.iss.SignedStatus(t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	st, iss, err := VerifyStatus(s, o.rootCrt)
	if err != nil {
		t.Fatal(err)
	}
	if !iss.NotAfter.Equal(o.iss.Cert().NotAfter) || st.OrgID != o.iss.OrgID() || st.Head != o.iss.Head() {
		t.Fatalf("status %+v: not the issuer's", st)
	}
	if len(st.Members) != 1 || st.Members[0].Name != "web-1" || st.Members[0].Serial != hex.EncodeToString(web.SerialNumber.Bytes()) || !st.Members[0].Revoked || st.Members[0].MachineID != "m-web-1" {
		t.Fatalf("members %+v, want web-1 revoked at serial %s", st.Members, hex.EncodeToString(web.SerialNumber.Bytes()))
	}
	if st.Members[0].Key != encKey(t, web.PublicKey) {
		t.Fatalf("web-1's key %q, want its leaf's %q", st.Members[0].Key, encKey(t, web.PublicKey))
	}
	if len(st.Tokens) != 1 || st.Tokens[0].Name != "db-1" || strings.Contains(string(s.Body), tok) {
		t.Fatalf("tokens %+v: want db-1's id, never the token", st.Tokens)
	}
	if st.Renewal == nil || st.Renewal.Head != st.Head {
		t.Fatalf("renewal request %+v: want one at the status's head", st.Renewal)
	}
}

const dashModel = "../../spec/proverif/orgdash.pv"

// TestOrgDashModelBindings: each BIND:dash.* of spec/proverif/orgdash.pv
// changed in the honest status, as a relay can, is refused.
func TestOrgDashModelBindings(t *testing.T) {
	src, err := os.ReadFile(dashModel)
	if err != nil {
		t.Fatal(err)
	}
	var model []string
	for _, m := range regexp.MustCompile(`BIND:(dash\.[a-z0-9.]+)`).FindAllSubmatch(src, -1) {
		model = append(model, string(m[1]))
	}
	slices.Sort(model)
	if rows := []string{"dash.notafter", "dash.ordersig", "dash.org", "dash.serial", "dash.statussig"}; !slices.Equal(model, rows) {
		t.Fatalf("%s BIND ids %v, rows %v: each binding of the model needs one row", dashModel, model, rows)
	}
	o := newOrg(t)
	o.enrol(t, "web-1", "web")
	honest, err := o.iss.SignedStatus(t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyStatus(honest, o.rootCrt); err != nil {
		t.Fatalf("honest status: %v", err)
	}
	other := newOrg(t)
	foreign, err := other.iss.SignedStatus(t0)
	if err != nil {
		t.Fatal(err)
	}
	var st Status
	if err := json.Unmarshal(honest.Body, &st); err != nil {
		t.Fatal(err)
	}
	st.Members = nil // a relay drops a member
	edited, _ := json.Marshal(st)
	for name, s := range map[string]SignedStatus{
		// BIND:dash.statussig: the body as the issuer signed it, by the key of its certificate
		"statussig: a member dropped":       {Body: edited, Sig: honest.Sig},
		"statussig: another issuer's sig":   {Body: honest.Body, Sig: foreign.Sig},
		"statussig: another organisation's": foreign,
		"statussig: no signature":           {Body: honest.Body},
	} {
		if _, _, err := VerifyStatus(s, o.rootCrt); err == nil {
			t.Errorf("%s: taken, want refused", name)
		}
	}
	// BIND:dash.notafter: days left come from the signed issuer
	// certificate; the status has no other NotAfter a relay could edit.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(honest.Body, &top); err != nil {
		t.Fatal(err)
	}
	for k := range top {
		if strings.Contains(k, "not_after") || strings.Contains(k, "days") || strings.Contains(k, "expires") {
			t.Errorf("status field %q: the issuer's NotAfter is its certificate's only", k)
		}
	}
	// The relay's own check (CheckStatusSignature) takes the foreign status:
	// it proves nothing without the pinned root.
	if _, _, err := CheckStatusSignature(foreign); err != nil {
		t.Errorf("the relay's check of a well-signed status: %v", err)
	}
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id, _ := OrgID(rk.Public())
	otherRoot, err := NewRoot(rk, id, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyStatus(honest, otherRoot); err == nil {
		t.Error("a status under another root: taken, want refused")
	}
	orderBindings(t)
}

// orderBindings: the revoke order's rows (order.go).
func orderBindings(t *testing.T) {
	sign := func(o *org, root crypto.Signer, ord Order) SignedOrder {
		t.Helper()
		body, err := json.Marshal(ord)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := crypto.SignMessage(root, rand.Reader, append([]byte(orderPrefix), body...), crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		return SignedOrder{Body: body, Sig: sig}
	}
	honest := func(o *org, name, serial string) Order {
		return Order{OrgID: o.iss.OrgID(), Act: ActRevokeOrder, Name: name, Serial: serial, NotAfter: t0.Add(OrderLife)}
	}
	o := newOrg(t)
	web, _ := o.enrol(t, "web-1", "web")
	db, _ := o.enrol(t, "db-1", "db")
	other := newOrg(t)
	ib, _ := json.Marshal(honest(o, "web-1", hex.EncodeToString(web.SerialNumber.Bytes())))
	byIssuer := SignedOrder{Body: ib, Sig: ed25519.Sign(o.iss.key, append([]byte(orderPrefix), ib...))}
	foreign := honest(o, "web-1", hex.EncodeToString(web.SerialNumber.Bytes()))
	foreign.OrgID = other.iss.OrgID()
	for name, s := range map[string]SignedOrder{
		// BIND:dash.ordersig: the organisation root's signature
		"ordersig: another root's":   sign(o, other.root, honest(o, "web-1", hex.EncodeToString(web.SerialNumber.Bytes()))),
		"ordersig: the issuer's key": byIssuer,
		// BIND:dash.serial: a serial of the name's current enrolment
		"serial: another member's": sign(o, o.root, honest(o, "web-1", hex.EncodeToString(db.SerialNumber.Bytes()))),
		"serial: none of it":       sign(o, o.root, honest(o, "web-1", "ff")),
		// BIND:dash.org: of this organisation
		"org: another organisation's": sign(o, o.root, foreign),
	} {
		if _, err := o.iss.ApplyOrder(s, t0); err == nil {
			t.Errorf("%s: applied, want refused", name)
		}
	}
	ok := sign(o, o.root, honest(o, "web-1", hex.EncodeToString(web.SerialNumber.Bytes())))
	if got, err := o.iss.ApplyOrder(ok, t0); err != nil || got.Name != "web-1" {
		t.Fatalf("the honest order: %q, %v", got.Name, err)
	}
	if _, err := o.iss.ApplyOrder(ok, t0); err == nil {
		t.Error("the same order again: applied, want refused (revoked already)")
	}
	if _, err := o.iss.ApplyOrder(ok, t0.Add(OrderLife)); err == nil {
		t.Error("a void order: applied, want refused")
	}
}

// A status too large for the relay's put is cut until it fits, the same
// way each time: first the requests of who has the most, never a
// revocation or the access rules while anything else is left, and what is
// left out is said.
func TestStatusFitsTheRelaysPut(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat("x", 1000)
	full := func() *Status {
		st := &Status{OrgID: "acme", Policy: &orgid.SignedPolicy{Body: []byte(pad)}, RevokedAll: true}
		for n := range 700 {
			st.Requests = append(st.Requests, StatusGrantRequest{ID: fmt.Sprintf("m-%04d", n), Who: "person:mallory@example.com", At: t0.Add(time.Duration(n)), Req: pad})
		}
		for n := range 3 {
			st.Requests = append(st.Requests, StatusGrantRequest{ID: fmt.Sprintf("b-%04d", n), Who: "person:bob@example.com", At: t0.Add(time.Hour), Req: pad})
		}
		for n := range 40 {
			st.Tokens = append(st.Tokens, StatusToken{ID: fmt.Sprintf("t-%04d", n), Name: pad})
			st.Invites = append(st.Invites, StatusInvite{ID: fmt.Sprintf("i-%04d", n), Person: pad})
			st.Members = append(st.Members, StatusMember{Name: fmt.Sprintf("m-%04d", n), Revoked: n%2 == 0, MachineID: pad})
			st.Grants = append(st.Grants, StatusGrant{Serial: fmt.Sprintf("g-%04d", n), Cert: []byte(pad)})
			st.People = append(st.People, Person{Email: fmt.Sprintf("p-%04d", n), Removed: n%2 == 0, Role: pad})
		}
		return st
	}
	const kept = 1100 // a list element's JSON, at least 1,000 bytes, and at most
	for name, c := range map[string]struct {
		most  int
		check func(st *Status) bool
	}{
		"the requests of who has the most": {500_000, func(st *Status) bool {
			bob := 0
			for _, r := range st.Requests {
				if strings.HasPrefix(r.ID, "b-") {
					bob++
				}
			}
			return bob == 3 && len(st.Requests) > 3 && len(st.Requests) < 700 && len(st.Tokens) == 40 && st.RevokedAll
		}},
		"then tokens and invites": {200_000, func(st *Status) bool {
			return len(st.Requests) == 0 && len(st.Tokens)+len(st.Invites) < 80 && len(st.Members) == 40 && st.RevokedAll
		}},
		"the revoked last": {50 * kept, func(st *Status) bool {
			for _, m := range st.Members {
				if !m.Revoked {
					return false
				}
			}
			return len(st.Members) == 20 && len(st.Grants) == 0 && len(st.People) >= 20 && st.RevokedAll
		}},
		"a revocation left out is said": {20 * kept, func(st *Status) bool { return len(st.Members) < 20 && !st.RevokedAll }},
	} {
		st, again := full(), full()
		slices.Reverse(again.Requests)
		slices.Reverse(again.Tokens)
		slices.Reverse(again.Members)
		for _, s := range []*Status{st, again} {
			if err := s.fit(c.most); err != nil {
				t.Fatal(err)
			}
		}
		b, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > c.most || !st.Truncated || st.Policy == nil {
			t.Errorf("%s: %d bytes of at most %d, truncated %v, policy %v", name, len(b), c.most, st.Truncated, st.Policy != nil)
		}
		if !c.check(st) {
			t.Errorf("%s: %d requests, %d tokens, %d invites, %d members, %d grants, %d people, every revocation %v", name, len(st.Requests), len(st.Tokens), len(st.Invites), len(st.Members), len(st.Grants), len(st.People), st.RevokedAll)
		}
		ids := func(s *Status) (l []string) {
			for _, r := range s.Requests {
				l = append(l, r.ID)
			}
			slices.Sort(l)
			return append(l, fmt.Sprint(len(s.Tokens), len(s.Members)))
		}
		if !slices.Equal(ids(st), ids(again)) {
			t.Errorf("%s: another order keeps other requests", name)
		}
	}
	small := &Status{RevokedAll: true, Requests: full().Requests[:3]}
	if err := small.fit(maxStatusBody); err != nil || small.Truncated || len(small.Requests) != 3 {
		t.Errorf("a status that fits was cut: %v, %d requests", err, len(small.Requests))
	}
}

// The issuer signs a status the relay's put of 1 MiB takes, with the access
// policy, when its log already holds more open requests than fit.
func TestSignedStatusFitsWithManyRequests(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	r := o.ask(t, "first-0001", time.Hour, t0.Add(time.Minute))
	q := o.iss.grants.reqs[r.ID]
	for n := range 900 { // as an earlier release's issuer took them
		c := *q
		c.ID = fmt.Sprintf("old-%04d", n)
		o.iss.grants.reqs[c.ID] = &c
	}
	s, err := o.iss.SignedStatus(t0.Add(2 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	put, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := VerifyStatus(s, o.rootCrt)
	if err != nil {
		t.Fatal(err)
	}
	if len(put) > 1<<20 || len(put) < 900_000 || !st.Truncated || len(st.Members) == 0 {
		t.Fatalf("a put of %d bytes, %d requests, %d members, truncated %v", len(put), len(st.Requests), len(st.Members), st.Truncated)
	}
}
