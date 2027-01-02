// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
)

func (c *crossOrg) giveBack(t *testing.T, m *member, id string, at time.Time) (GrantAnswer, error) {
	t.Helper()
	return c.crossAct(t, m, GiveBack("", id, c.vendor.vlog.org, string(c.genesis)), at)
}

// The machine that asked another organisation gives its request back: an
// open one is answered, so no approver grants it; a granted one's grant is
// on the next CRL, an approver's direct grant of it included.
func TestVendorGivesItsRequestBack(t *testing.T) {
	t.Parallel()
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	if _, err := c.crossAsk(t, "xreq-0001", at); err != nil {
		t.Fatal(err)
	}
	r := c.request(t, "xreq-0001", at)
	if ans, err := c.giveBack(t, &c.eng, "xreq-0001", at.Add(time.Second)); err != nil || ans.Request != "xreq-0001" {
		t.Fatalf("an open request given back: %+v, %v", ans, err)
	}
	if got := c.status(t, at.Add(time.Second)).Requests; len(got) != 0 {
		t.Errorf("given back, still listed for its approvers: %+v", got)
	}
	_, err := c.crossAct(t, &c.alice, c.approval(r, at.Add(2*time.Second)), at.Add(2*time.Second))
	wantRefused(t, err, "revoked")
	listed := func(at time.Time) []string { sns, _, _ := c.iss.grantSerials(at); return sns }
	if sns := listed(at.Add(time.Second)); len(sns) != 1 || sns[0] != hex.EncodeToString(orgid.DirectSerial(c.iss.OrgID(), "xreq-0001").Bytes()) {
		t.Errorf("the CRL lists %q, want the direct grant an approver may have signed with no issuer", sns)
	}

	if _, err := c.crossAsk(t, "xreq-0002", at); err != nil {
		t.Fatal(err)
	}
	g, err := c.crossAct(t, &c.alice, c.approval(c.request(t, "xreq-0002", at), at), at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.giveBack(t, &c.eng, "xreq-0002", at.Add(time.Minute)); err != nil {
		t.Fatalf("a granted request given back: %v", err)
	}
	found := false
	for _, sn := range listed(at.Add(time.Minute)) {
		found = found || sn == g.Serial
	}
	if !found {
		t.Errorf("the CRL does not list grant %s, given back", g.Serial)
	}
	_, err = c.giveBack(t, &c.eng, "xreq-0002", at.Add(2*time.Minute))
	wantRefused(t, err, "revoked already") // the CLI's re-run reads this
}

// Only the key that made the request gives it back: not another machine of
// the vendor, not another vendor, not a machine of the vendor for a
// member's request, and not a body its key did not sign.
func TestOnlyTheAskersKeyGivesBack(t *testing.T) {
	t.Parallel()
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	if _, err := c.crossAsk(t, "xreq-0001", at); err != nil {
		t.Fatal(err)
	}
	req := c.request(t, "xreq-0001", at).Req
	own := c.ask(t, "req-00000001", time.Hour, at)
	other := c.vendor.member(t, "eng-two", "dan@vendor.example", "web")
	_, err := c.giveBack(t, &other, "xreq-0001", at)
	wantRefused(t, err, "another key made that request")
	_, err = c.giveBack(t, &c.eng, own.ID, at)
	wantRefused(t, err, "no such request of that organisation")
	_, err = c.giveBack(t, &c.eng, "xreq-0009", at)
	wantRefused(t, err, "no such request of that organisation")
	third := newGrantOrg(t)
	m := third.member(t, "eng-mac", "dan@vendor.example", "web")
	_, err = c.crossAct(t, &m, GiveBack("", "xreq-0001", third.vlog.org, string(third.vlog.log.Lines()[0])), at)
	wantRefused(t, err, "no such request of that organisation")

	sign := func(m *member, org string, at time.Time) GrantRequest {
		r, err := SignGrant(GiveBack(org, "xreq-0001", c.vendor.vlog.org, string(c.genesis)), m.key, m.cert.Raw, at)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	forged := sign(&c.eng, c.iss.OrgID(), at)
	forged.Sig[0] ^= 1
	if _, err := c.iss.ApplyGrant(forged, at); err == nil {
		t.Error("a body its key did not sign gave the request back")
	}
	if got := c.status(t, at).Requests; len(got) != 2 {
		t.Errorf("the open requests after the refusals: %+v, want both", got)
	}
	// The same rule for an approver's machine reading the request box.
	for name, k := range map[string]struct {
		r    GrantRequest
		now  time.Time
		want bool
	}{
		"the asker's":         {sign(&c.eng, c.iss.OrgID(), at), at, true},
		"another key's":       {sign(&other, c.iss.OrgID(), at), at, false},
		"of another customer": {sign(&c.eng, "o-else", at), at, false},
		"forged":              {forged, at, false},
		"void":                {sign(&c.eng, c.iss.OrgID(), at.Add(-OrderLife-2*ClockSkew)), at, false},
	} {
		if id, ok := GivenBack(c.iss.OrgID(), k.r, req, k.now); ok != k.want || ok && id != "xreq-0001" {
			t.Errorf("%s: GivenBack %q %v, want %v", name, id, ok, k.want)
		}
	}
}

// restated is the vendor's engineer with a certificate it made itself, which
// states name.
func (c *crossOrg) restated(t *testing.T, name string, at time.Time) member {
	t.Helper()
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, c.eng.key.Public(), c.eng.key)
	if err != nil {
		t.Fatal(err)
	}
	return member{cert: parse(t, der), key: c.eng.key}
}

// Asked and given back again and again, each round put a serial on every CRL
// for up to 8 days, with no bound but the relay's: one other organisation
// outgrew the relay's copy of the CRL in hours. One makes 16 a day here, all
// of them 128, answered or not, and those of 8 days fit.
func TestRequestsOfOtherOrganisationsAreBoundedADay(t *testing.T) {
	t.Parallel()
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	n := 0
	round := func(c *crossOrg) error {
		n++
		id := fmt.Sprintf("xreq-%05d", n)
		if _, err := c.crossAct(t, &c.eng, GrantAct{Act: GrantAsk, ID: id, Where: "machine:crm", Service: "web", ForS: int64(orgid.MaxCrossGrantLife / time.Second), Reason: "V", VOrg: c.vendor.vlog.org, Genesis: string(c.genesis)}, at); err != nil {
			return err
		}
		if _, err := c.giveBack(t, &c.eng, id, at); err != nil {
			t.Fatal(err)
		}
		at = at.Add(20 * time.Second)
		return nil
	}
	for i := range maxCrossAsksPerOrg {
		if err := round(c); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
	}
	if err := round(c); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "ask again tomorrow") {
		t.Fatalf("one more than a day's: %v, want ErrRefused naming when to ask again", err)
	}
	made := maxCrossAsksPerOrg
	for made < maxCrossAsks { // other vendors, until all of them made a day's
		v := &crossOrg{grantOrg: c.grantOrg, vendor: newGrantOrg(t)}
		v.eng, v.genesis = v.vendor.member(t, "eng-mac", "dan@vendor.example", "web"), v.vendor.vlog.log.Lines()[0]
		for range maxCrossAsksPerOrg {
			if err := round(v); err != nil {
				t.Fatalf("after %d: %v", made, err)
			}
			made++
		}
	}
	v := &crossOrg{grantOrg: c.grantOrg, vendor: newGrantOrg(t)}
	v.eng, v.genesis = v.vendor.member(t, "eng-mac", "dan@vendor.example", "web"), v.vendor.vlog.log.Lines()[0]
	if err := round(v); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "ask again tomorrow") {
		t.Fatalf("one more than a day's of all organisations: %v, want ErrRefused", err)
	}
	der, err := c.iss.CRL(at)
	if err != nil {
		t.Fatal(err)
	}
	l, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(l.RevokedCertificateEntries); n != maxCrossAsks || 8*len(der)*4/3 > maxOrgCRL { // 8 days of them, in base64
		t.Fatalf("a day's CRL: %d entries, %d bytes; 8 days are to fit %d", n, len(der), maxOrgCRL)
	}
	at = at.Add(OrderLife)
	c.eng = c.restated(t, "eng-mac", at)
	if err := round(c); err != nil {
		t.Fatalf("the next day: %v", err)
	}
}

// A request given back already, given back again under a new name in a
// certificate the sender made itself, left a line in the issuer's log each
// time.
func TestGivingBackAgainLeavesFewLines(t *testing.T) {
	t.Parallel()
	c := newCrossOrg(t)
	at := t0.Add(time.Minute)
	if _, err := c.crossAsk(t, "xreq-0001", at); err != nil {
		t.Fatal(err)
	}
	if _, err := c.giveBack(t, &c.eng, "xreq-0001", at); err != nil {
		t.Fatal(err)
	}
	from := len(c.lines)
	for i := range 3 * maxStrangerRefusals {
		again := c.restated(t, fmt.Sprintf("n%d", i), at)
		if _, err := c.giveBack(t, &again, "xreq-0001", at); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "revoked already") {
			t.Fatalf("again: %v, want ErrRefused, revoked already", err)
		}
	}
	if n := len(c.lines) - from; n > maxStrangerRefusals {
		t.Fatalf("%d repeats left %d lines in the issuer's log, want %d at most", 3*maxStrangerRefusals, n, maxStrangerRefusals)
	}
}
