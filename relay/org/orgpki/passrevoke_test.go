// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

const passA, passB = "p-00000000000000aa", "p-00000000000000bb"

// passChain is crm/web passed on by alice to bob (passA), and by bob to
// carol (passB), until until: the bytes orgid's GivePass makes.
func (o *grantOrg) passChain(t *testing.T, at, until time.Time) []byte {
	t.Helper()
	return o.passChainOf(t, passA, passB, at, until)
}

func (o *grantOrg) passChainOf(t *testing.T, first, second string, at, until time.Time) []byte {
	t.Helper()
	return o.passChainBy(t, [2]string{first, second}, o.alice, o.bob, o.carol, at, until)
}

// passChainBy is a pass from a to b (ids[0]) and on to c (ids[1]).
func (o *grantOrg) passChainBy(t *testing.T, ids [2]string, a, b, c member, at, until time.Time) []byte {
	t.Helper()
	var acts []GrantRequest
	up := ""
	for i, s := range []struct {
		id       string
		by, for_ member
		more     int
	}{{ids[0], a, b, 1}, {ids[1], b, c, 0}} {
		key, err := orglog.KeyID(s.for_.cert.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"org_id":%q,"id":%q,"who":"person:%s","where":"machine:crm","service":"web","key":%q,"at":%q,"nb":%q,"until":%q`,
			o.iss.OrgID(), s.id, "x@acme.com", key, at.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339), until.UTC().Format(time.RFC3339))
		if i == 0 {
			body += `,"more":1}`
		} else {
			body += fmt.Sprintf(`,"up":%q}`, up)
		}
		sig, err := crypto.SignMessage(s.by.key, nil, append([]byte("nfltr-org-pass-v1\x00"), body...), crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		acts = append(acts, GrantRequest{Body: []byte(body), Sig: sig, Cert: s.by.cert.Raw})
		signer, _ := orglog.KeyID(s.by.cert.PublicKey)
		sum := sha256.Sum256(append([]byte("nfltr-org-pass-up-v1\x00"+signer+"\x00"), body...))
		up = hex.EncodeToString(sum[:])
	}
	raw, err := json.Marshal(acts)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// endPass is m's (nil: the owner's) revoke of pass id at at, carrying chain.
func (o *grantOrg) endPass(t *testing.T, m *member, id string, chain []byte, at time.Time) error {
	t.Helper()
	var key crypto.Signer = o.root
	var cert []byte
	if m != nil {
		key, cert = m.key, m.cert.Raw
	}
	r, err := SignGrant(GrantAct{OrgID: o.iss.OrgID(), Act: GrantRevoke, ID: id}, key, cert, at)
	if err != nil {
		t.Fatal(err)
	}
	r.Req = chain
	_, err = o.iss.ApplyGrant(r, at)
	return err
}

// passListed: the list names step id as revoked by m (nil: by the owner or an
// admin).
func (o *grantOrg) passListed(t *testing.T, id string, m *member, at time.Time) bool {
	t.Helper()
	by := ""
	if m != nil {
		var err error
		if by, err = orglog.KeyID(m.cert.PublicKey); err != nil {
			t.Fatal(err)
		}
	}
	der, err := o.iss.CRL(at)
	if err != nil {
		t.Fatal(err)
	}
	return lists(der, orgid.PassSerial(o.iss.OrgID(), id, by))
}

// The list names a revoked pass until it ends on every clock, and a
// reopened issuer's too: revoked by whoever signed that step or one above
// it, and by the owner, who needs no pass to show.
func TestThePassAGiverRevokesIsListed(t *testing.T) {
	t.Parallel()
	at := t0.Add(time.Minute)
	until := at.Add(2 * time.Hour)
	for name, c := range map[string]struct {
		by   func(o *grantOrg) *member
		id   string
		bare bool
		want string // of the refusal; "": listed
	}{
		"alice, her own":              {func(o *grantOrg) *member { return &o.alice }, passA, false, ""},
		"alice, the step below hers":  {func(o *grantOrg) *member { return &o.alice }, passB, false, ""},
		"bob, his own":                {func(o *grantOrg) *member { return &o.bob }, passB, false, ""},
		"bob, the one he was given":   {func(o *grantOrg) *member { return &o.bob }, passA, false, "bob@acme.com did not give pass " + passA},
		"carol, the one she uses":     {func(o *grantOrg) *member { return &o.carol }, passB, false, "carol@acme.com did not give pass " + passB},
		"alice, with no pass to show": {func(o *grantOrg) *member { return &o.alice }, passA, true, "alice@acme.com did not give pass"},
		"the owner":                   {func(*grantOrg) *member { return nil }, passA, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newGrantOrg(t)
			chain := o.passChain(t, at, until)
			end := until
			if c.bare {
				chain, end = nil, at.Add(MaxGrantFor+ClockSkew) // of one signed on a clock ahead of the issuer's
			}
			err := o.endPass(t, c.by(o), c.id, chain, at)
			if c.want != "" {
				if err == nil || !strings.Contains(err.Error(), c.want) || o.passListed(t, c.id, c.by(o), at) {
					t.Fatalf("%v, listed %v", err, o.passListed(t, c.id, c.by(o), at))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := o.endPass(t, c.by(o), c.id, chain, at); err == nil || !strings.Contains(err.Error(), "revoked already") {
				t.Fatalf("again: %v", err)
			}
			for _, x := range []struct {
				at   time.Time
				want bool
			}{{at, true}, {end.Add(ClockSkew - time.Second), true}, {end.Add(ClockSkew), false}} {
				if got := o.passListed(t, c.id, c.by(o), x.at); got != x.want {
					t.Fatalf("at %s listed: %v", x.at, got)
				}
			}
			var err2 error
			if o.iss, err2 = Open(o.lines, o.iss.key, o.sink); err2 != nil {
				t.Fatal(err2)
			}
			if !o.passListed(t, c.id, c.by(o), at) {
				t.Fatal("an issuer that was started again forgot it")
			}
		})
	}
}

// What the issuer cannot take: a pass that is altered, not this one's, or
// over; nor a request with the name of a pass, whose end would be the pass's.
func TestARevokeOfNoPassIsRefused(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	chain := o.passChain(t, at, at.Add(time.Hour))
	for name, c := range map[string]struct {
		id    string
		chain []byte
		at    time.Time
		want  string
	}{
		"another's": {"p-00000000000000cc", chain, at, "the pass its revoke carries"},
		"altered":   {passA, []byte(strings.Replace(string(chain), "a", "b", 1)), at, "the pass its revoke carries"},
		"over":      {passA, chain, at.Add(time.Hour), "has ended"},
	} {
		if err := o.endPass(t, &o.alice, c.id, c.chain, c.at); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := o.act(t, &o.carol, GrantAct{Act: GrantAsk, ID: passA, Where: "machine:crm", Service: "web", ForS: 3600}, at)
	wantRefused(t, err, "a request's id does not start with p-")
}

// Whoever uses a pass keeps nobody from ending it, and ends nobody's: bob
// signs a pass of the same name as alice's and revokes that one, which the
// list says of his key alone. The owner and alice still end hers, each until
// its own time.
func TestAPassOfTheSameNameChangesNothing(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	until := at.Add(2 * time.Hour)
	chain := o.passChain(t, at, until)
	forged := o.passChainBy(t, [2]string{passA, passB}, o.bob, o.carol, o.alice, at, at.Add(time.Minute))
	if err := o.endPass(t, &o.bob, passA, forged, at); err != nil {
		t.Fatal(err)
	}
	if !o.passListed(t, passA, &o.bob, at) || o.passListed(t, passA, &o.alice, at) || o.passListed(t, passA, nil, at) {
		t.Fatal("bob's revoke of his own is listed as another's")
	}
	for _, m := range []*member{nil, &o.alice} {
		c := chain
		if m == nil {
			c = nil
		}
		if err := o.endPass(t, m, passA, c, at); err != nil || !o.passListed(t, passA, m, until.Add(-time.Second)) {
			t.Errorf("alice's pass is not ended after bob's of that name: %v", err)
		}
	}
}

// One person fills no list: past MaxOutstanding revoked passes that have not
// ended the issuer lists no more of theirs, and says where the revoke still
// is; another person's, and theirs once those have ended, it lists.
func TestOnePersonsRevokedPassesAreBounded(t *testing.T) {
	t.Parallel()
	o := newGrantOrg(t)
	at := t0.Add(time.Minute)
	until := at.Add(time.Hour)
	end := func(m *member, n int, at time.Time) error {
		first, second := fmt.Sprintf("p-%016x", 2*n), fmt.Sprintf("p-%016x", 2*n+1)
		id := first
		if m == &o.bob { // his is the second step
			id = second
		}
		return o.endPass(t, m, id, o.passChainOf(t, first, second, at, at.Add(time.Hour)), at)
	}
	for n := range MaxOutstanding {
		if err := end(&o.alice, n, at); err != nil {
			t.Fatalf("revoke %d: %v", n, err)
		}
	}
	if err := end(&o.alice, MaxOutstanding, at); err == nil || !strings.Contains(err.Error(), "still read this revoke in your mailbox") {
		t.Errorf("one past the bound: %v", err)
	}
	if err := end(&o.bob, MaxOutstanding+1, at); err != nil {
		t.Errorf("bob's, beside alice's: %v", err)
	}
	if err := end(&o.alice, MaxOutstanding+2, until.Add(time.Minute)); err != nil {
		t.Errorf("alice's, once hers have ended: %v", err)
	}
}
