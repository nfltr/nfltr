// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// passMan is a member as a pass's giver or holder.
type passMan struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	who  string
	id   string // orglog.KeyID
}

func (o *testOrg) passMan(t testing.TB, name, email string) passMan {
	t.Helper()
	c, k := o.person(t, name, email, "ci")
	id, err := orglog.KeyID(c.PublicKey)
	check(t, err)
	return passMan{cert: o.logged(t, c), key: k, who: KindPerson + ":" + email, id: id}
}

// signStep is step s signed by m, as one element of a pass.
func (m passMan) signStep(t testing.TB, s passStep) SignedAct {
	t.Helper()
	body := mustJSON(t, s)
	return SignedAct{Body: body, Sig: ed25519.Sign(m.key, append([]byte(passPrefix), body...)), Cert: m.cert.Raw}
}

// passOrg is an organisation whose rule lets ana use db-1/pg and pass it on
// for allow steps: ben and cem are members with no rule, dan has ana's rule.
type passOrg struct {
	o                  *testOrg
	ana, ben, cem, dan passMan
	self               Checked
	at                 time.Time
	allow              int
	outside            bool // ... to outsiders too
	rules              *Rules
}

func newPassOrg(t testing.TB) *passOrg {
	t.Helper()
	o := newTestOrg(t, t0)
	o.takeCRL(t, t0)
	g := &passOrg{o: o, self: Checked{Name: "db-1", Groups: []string{"db"}}, at: t0.Add(time.Minute), allow: 3}
	g.ana, g.ben = o.passMan(t, "ana-1", "ana@acme.com"), o.passMan(t, "ben-1", "ben@acme.com")
	g.cem, g.dan = o.passMan(t, "cem-1", "cem@acme.com"), o.passMan(t, "dan-1", "dan@acme.com")
	_, err := o.ml.take(o.ver)
	check(t, err)
	g.rules = &Rules{}
	g.take(t, 1, g.at, "person:ana@acme.com", "person:dan@acme.com")
	return g
}

// take has the machine take the status of at with the rules number, one for
// each of who, that names every member in force but those of revoked.
func (g *passOrg) take(t testing.TB, number int64, at time.Time, who ...string) {
	g.takeNaming(t, number, at, nil, who...)
}

func (g *passOrg) takeNaming(t testing.TB, number int64, at time.Time, members []any, who ...string) {
	t.Helper()
	var rs []Rule
	for _, w := range who {
		rs = append(rs, Rule{Who: w, Where: "machine:db-1", Service: "pg", Pass: g.allow, Outside: g.outside})
	}
	sp := g.o.policy(t, Policy{Number: number, Rules: rs})
	msg := g.o.status(t, at, at.Add(24*time.Hour), &sp)
	if members != nil { // signed again with them
		var sm map[string][]byte
		check(t, json.Unmarshal(msg, &sm))
		var body map[string]any
		check(t, json.Unmarshal(sm["body"], &body))
		body["members"] = members
		b := mustJSON(t, body)
		msg = mustJSON(t, map[string][]byte{"body": b, "sig": ed25519.Sign(g.o.issKey, append([]byte(statusPrefix), b...))})
	}
	took, err := g.rules.Take(msg, g.o.ver, at)
	if err != nil || !took {
		t.Fatalf("the status was not taken: %v %v", took, err)
	}
}

// step is a step to m for db-1/pg from now on, for an hour, more to follow.
func (g *passOrg) step(id int, m passMan, more int) passStep {
	return passStep{OrgID: g.o.orgID, ID: fmt.Sprintf("p-%016x", id), Who: m.who, Where: "machine:db-1", Service: "pg", Key: m.id,
		At: g.at.UTC(), NB: g.at.UTC(), Until: g.at.Add(30 * time.Minute).UTC(), More: more}
}

// passLink is one step of a chain: who signs what.
type passLink struct {
	by   passMan
	step passStep
}

// chain signs the steps, each naming the one before it.
func chain(t testing.TB, links ...passLink) []byte {
	t.Helper()
	var acts []SignedAct
	up := ""
	for _, l := range links {
		l.step.Up = up
		sa := l.by.signStep(t, l.step)
		acts, up = append(acts, sa), passUp(l.by.id, sa.Body)
	}
	return mustJSON(t, acts)
}

// carrier is the certificate m's session presents raw in.
func (g *passOrg) carrier(t testing.TB, m passMan, raw []byte) *x509.Certificate {
	t.Helper()
	return passCarrierOf(t, g.o.orgID, "p-0", m.cert, m.key, raw)
}

func passCarrierOf(t testing.TB, orgID, id string, leaf *x509.Certificate, key crypto.Signer, raw []byte) *x509.Certificate {
	t.Helper()
	if p, err := readPass(raw, orgID); err == nil {
		id = p.steps[len(p.steps)-1].ID
	}
	der, err := passCarrier(orgID, id, leaf, key, raw)
	check(t, err)
	c, err := x509.ParseCertificate(der)
	check(t, err)
	return c
}

// open is db-1's answer to m's session for pg on the pass raw, at at.
func (g *passOrg) open(t testing.TB, m passMan, raw []byte, at time.Time) (time.Time, string, error) {
	t.Helper()
	return admitClient(g.o.ver, g.rules, []*x509.Certificate{m.cert, g.o.iss, g.carrier(t, m, raw)}, g.self, []string{"pg"}, at)
}

// Ana passes db-1/pg to ben, ben to cem, cem on: each is let in by the chain
// alone, until the smallest limit, and the audit names every step. With
// nothing passed on, none of them is.
func TestPassAdmitsItsHolder(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	one := passLink{g.ana, g.step(1, g.ben, 2)}
	two := passLink{g.ben, g.step(2, g.cem, 1)}
	two.step.Until = g.at.Add(10 * time.Minute).UTC()
	three := passLink{g.cem, g.step(3, g.dan, 0)}
	three.step.Until = g.at.Add(20 * time.Minute).UTC() // wider than cem has: gives no more
	g.take(t, 2, g.at.Add(time.Second), "person:ana@acme.com")
	for _, c := range []struct {
		who   passMan
		links []passLink
		until time.Duration
		by    string
	}{
		{g.ben, []passLink{one}, 30 * time.Minute, "pass p-0000000000000001 by person:ana@acme.com for person:ben@acme.com"},
		{g.cem, []passLink{one, two}, 10 * time.Minute, "pass p-0000000000000001 by person:ana@acme.com for person:ben@acme.com, pass p-0000000000000002 by person:ben@acme.com for person:cem@acme.com"},
		{g.dan, []passLink{one, two, three}, 10 * time.Minute, "pass p-0000000000000001 by person:ana@acme.com for person:ben@acme.com, pass p-0000000000000002 by person:ben@acme.com for person:cem@acme.com, pass p-0000000000000003 by person:cem@acme.com for person:dan@acme.com"},
	} {
		if _, err := AdmitClient(g.o.ver, g.rules, []*x509.Certificate{c.who.cert, g.o.iss}, g.self, []string{"pg"}, g.at); err == nil {
			t.Fatalf("%s is let in with no pass", c.who.who)
		}
		until, by, err := g.open(t, c.who, chain(t, c.links...), g.at)
		if err != nil || !until.Equal(g.at.Add(c.until)) || by != c.by {
			t.Fatalf("%s on %d steps: until %s (want %s), by %q (want %q): %v", c.who.who, len(c.links), until, g.at.Add(c.until), by, c.by, err)
		}
	}
}

// A rule that says nothing of passing on lets its holder in and nobody else:
// every pass is refused, whoever signed it. So it goes for a machine that
// learns the rule was changed to say nothing (PassOn.tla switch-ignored).
func TestARuleAloneIsNotPassedOn(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	if _, _, err := g.open(t, g.ben, chain(t, passLink{g.ana, g.step(1, g.ben, 0)}), g.at); err != nil {
		t.Fatalf("a pass on a rule that allows it: %v", err)
	}
	g.allow = 0
	g.take(t, 2, g.at.Add(time.Second), "person:ana@acme.com", "person:dan@acme.com")
	if _, _, err := g.open(t, g.ben, chain(t, passLink{g.ana, g.step(1, g.ben, 0)}), g.at); !errors.Is(err, errPassOff) {
		t.Fatalf("a pass with passing on off: %v", err)
	}
	if _, by, err := g.open(t, g.dan, chain(t, passLink{g.ana, g.step(1, g.dan, 0)}), g.at); err != nil || !strings.HasPrefix(by, "rule ") {
		t.Fatalf("a member with a rule of its own who shows a pass: %q, %v", by, err)
	}
}

// facts are what db-1 knows when all is well, for the chain by hand.
func (g *passOrg) facts(holder passMan) passFacts {
	f := passFacts{now: g.at, self: "db-1", services: []string{"pg"}, holder: holder.id, giver: true, giverUntil: g.at.Add(time.Hour), giverSteps: 3,
		members: map[string]passMember{}, revoked: map[string]map[string]bool{}, admins: map[string]bool{"admin": true}, list: g.at.Add(time.Hour)}
	for _, m := range []passMan{g.ana, g.ben, g.cem, g.dan} {
		f.members[m.id] = passMember{who: m.who, until: g.at.Add(time.Hour)}
	}
	return f
}

// Each way a chain of three does not carry its session, by the refusal the
// person reads. The names are PassOn.tla's mutants: the check that stops
// each is planted out in testdata/pass_mutants.txt.
func TestPassRefusals(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	base := func() ([]passLink, passFacts) {
		return []passLink{{g.ana, g.step(1, g.ben, 2)}, {g.ben, g.step(2, g.cem, 1)}, {g.cem, g.step(3, g.dan, 0)}}, g.facts(g.dan)
	}
	const s1, s2, s3 = "p-0000000000000001", "p-0000000000000002", "p-0000000000000003"
	late := g.at.Add(2 * time.Hour).UTC()
	for name, c := range map[string]struct {
		edit func(l []passLink, f *passFacts)
		want error
	}{
		"none":       {func([]passLink, *passFacts) {}, nil},
		"any-holder": {func(_ []passLink, f *passFacts) { f.holder = g.cem.id }, errPassHolder},
		"last-end-only": {func(l []passLink, f *passFacts) {
			l[0].step.Until = g.at.Add(time.Minute).UTC()
			f.now = g.at.Add(time.Minute)
		}, errPassEnded},
		"no-end-check": {func(l []passLink, f *passFacts) {
			l[2].step.Until = g.at.Add(time.Minute).UTC()
			f.now = g.at.Add(time.Minute)
		}, errPassEnded},
		"early":                 {func(l []passLink, _ *passFacts) { l[1].step.NB = g.at.Add(time.Second).UTC() }, errPassEarly},
		"root's cap":            {func(_ []passLink, f *passFacts) { f.most = time.Minute; f.now = g.at.Add(time.Minute) }, errPassEnded},
		"giver-end-ignored":     {func(_ []passLink, f *passFacts) { f.giverUntil = g.at }, errPassGiver},
		"stranger-starts":       {func(_ []passLink, f *passFacts) { f.giver = false }, errPassGiver},
		"passing on off":        {func(_ []passLink, f *passFacts) { f.giverSteps = 0 }, errPassOff},
		"rule-steps-ignored":    {func(_ []passLink, f *passFacts) { f.giverSteps = 2 }, errPassSteps},
		"steps-unchecked":       {func(l []passLink, _ *passFacts) { l[1].step.More = 0 }, errPassSteps},
		"steps-of-parent":       {func(l []passLink, _ *passFacts) { l[0].step.More = 1 }, errPassSteps},
		"last-service-only":     {func(l []passLink, f *passFacts) { l[0].step.Service = "ssh"; f.services = []string{"pg", "ssh"} }, errPassHere},
		"other service":         {func(_ []passLink, f *passFacts) { f.services = []string{"ssh"} }, errPassHere},
		"other machine":         {func(l []passLink, _ *passFacts) { l[1].step.Where = "machine:db-2" }, errPassHere},
		"revoke-of-last-only":   {func(_ []passLink, f *passFacts) { f.revoked[s1] = map[string]bool{g.ana.id: true} }, errPassRevoked},
		"revoke-by-signer-only": {func(_ []passLink, f *passFacts) { f.revoked[s3] = map[string]bool{g.ana.id: true} }, errPassRevoked},
		"admin-revoke-ignored":  {func(_ []passLink, f *passFacts) { f.revoked[s2] = map[string]bool{"admin": true} }, errPassRevoked},
		"root's revoke":         {func(_ []passLink, f *passFacts) { f.revoked[s2] = map[string]bool{rootRevoker: true} }, errPassRevoked},
		"anyone-revokes":        {func(_ []passLink, f *passFacts) { f.revoked[s1] = map[string]bool{g.ben.id: true, "z": true} }, nil},
		"giver-loss-ignored":    {func(_ []passLink, f *passFacts) { delete(f.members, g.ana.id) }, errPassMember},
		"middle-loss-ignored":   {func(_ []passLink, f *passFacts) { delete(f.members, g.ben.id) }, errPassMember},
		"holder-loss-ignored":   {func(_ []passLink, f *passFacts) { delete(f.members, g.dan.id) }, errPassMember},
		"another's key now": {func(_ []passLink, f *passFacts) {
			f.members[g.ben.id] = passMember{who: "person:eve@acme.com", until: late}
		}, errPassMember},
		"place ended": {func(_ []passLink, f *passFacts) { f.members[g.cem.id] = passMember{who: g.cem.who, until: g.at} }, errPassMember},
		"no-lapse":    {func(_ []passLink, f *passFacts) { f.list = g.at }, errPassStale},
		"no list":     {func(_ []passLink, f *passFacts) { f.list = time.Time{} }, errPassStale},
	} {
		l, f := base()
		c.edit(l, &f)
		p, err := readPass(chain(t, l...), g.o.orgID)
		check(t, err)
		until, err := p.admit(f)
		passTrace(p, f, until, err)
		if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if err != nil && !until.IsZero() {
			t.Errorf("%s: refused, until %s", name, until)
		}
	}
}

// The session ends at the smallest of every limit, whichever it is.
func TestPassEndsAtTheSmallestLimit(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	soon := g.at.Add(5 * time.Minute).UTC()
	for name, edit := range map[string]func(l []passLink, f *passFacts){
		"first step":  func(l []passLink, _ *passFacts) { l[0].step.Until = soon },
		"last step":   func(l []passLink, _ *passFacts) { l[1].step.Until = soon },
		"giver":       func(_ []passLink, f *passFacts) { f.giverUntil = soon },
		"giver place": func(_ []passLink, f *passFacts) { f.members[g.ana.id] = passMember{g.ana.who, soon} },
		"middle":      func(_ []passLink, f *passFacts) { f.members[g.ben.id] = passMember{g.ben.who, soon} },
		"holder":      func(_ []passLink, f *passFacts) { f.members[g.cem.id] = passMember{g.cem.who, soon} },
		"list":        func(_ []passLink, f *passFacts) { f.list = soon },
		"root's cap":  func(_ []passLink, f *passFacts) { f.most = 5 * time.Minute },
	} {
		l, f := []passLink{{g.ana, g.step(1, g.ben, 1)}, {g.ben, g.step(2, g.cem, 0)}}, g.facts(g.cem)
		edit(l, &f)
		p, err := readPass(chain(t, l...), g.o.orgID)
		check(t, err)
		if until, err := p.admit(f); err != nil || !until.Equal(soon) {
			t.Errorf("%s: until %s, want %s: %v", name, until, soon, err)
		}
	}
	s := g.step(1, g.ben, 0) // no end written: two hours
	s.Until = time.Time{}
	p, err := readPass(chain(t, passLink{g.ana, s}), g.o.orgID)
	check(t, err)
	f := g.facts(g.ben)
	f.giverUntil, f.list = g.at.Add(9*time.Hour), g.at.Add(9*time.Hour)
	f.members[g.ana.id], f.members[g.ben.id] = passMember{g.ana.who, f.list}, passMember{g.ben.who, f.list}
	if until, err := p.admit(f); err != nil || !until.Equal(g.at.Add(2*time.Hour)) {
		t.Errorf("a step with no end: until %s, want two hours: %v", until, err)
	}
}

// The reader takes one form of a pass and no other, and only steps that
// hang together.
func TestPassReader(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	one, two := passLink{g.ana, g.step(1, g.ben, 1)}, passLink{g.ben, g.step(2, g.cem, 0)}
	good := chain(t, one, two)
	if _, err := readPass(good, g.o.orgID); err != nil {
		t.Fatal(err)
	}
	acts := func(raw []byte) (a []SignedAct) { check(t, json.Unmarshal(raw, &a)); return a }
	// edited signs one step again after edit of its fields or bytes
	first := func(edit func(*passStep)) []byte { s := one.step; edit(&s); return chain(t, passLink{g.ana, s}) }
	body := func(edit func(string) string) []byte {
		b := []byte(edit(string(acts(chain(t, one))[0].Body)))
		return mustJSON(t, []SignedAct{{Body: b, Sig: ed25519.Sign(g.ana.key, append([]byte(passPrefix), b...)), Cert: g.ana.cert.Raw}})
	}
	other := acts(chain(t, passLink{g.ana, g.step(7, g.ben, 1)}, two)) // the same second step under another first
	dans := acts(chain(t, passLink{g.dan, one.step}, two))             // ... under the same words, signed by dan
	for name, c := range map[string]struct {
		raw  []byte
		want error
	}{
		"empty":                 {nil, errPassForm},
		"no steps":              {[]byte("[]"), errPassForm},
		"not a list":            {[]byte("null"), errPassForm},
		"trailing":              {append([]byte{}, append(good, ' ')...), errPassForm},
		"two values":            {append([]byte{}, append(good, good...)...), errPassForm},
		"spaced":                {[]byte(strings.Replace(string(good), ",", ", ", 1)), errPassForm},
		"too large":             {append([]byte{}, append(good, make([]byte, maxPassSize)...)...), errPassForm},
		"four steps":            {chain(t, one, two, passLink{g.cem, g.step(3, g.dan, 0)}, passLink{g.dan, g.step(4, g.ana, 0)}), errPassForm},
		"a request":             {mustJSON(t, []SignedAct{func() SignedAct { a := acts(good)[0]; a.Req = []byte("x"); return a }()}), errPassForm},
		"unknown field":         {body(func(s string) string { return s[:len(s)-1] + `,"act":"approve"}` }), errPassForm},
		"doubled field":         {body(func(s string) string { return `{"org_id":"x",` + s[1:] }), errPassForm},
		"field in capitals":     {body(func(s string) string { return strings.Replace(s, `"id"`, `"ID"`, 1) }), errPassForm},
		"another order":         {body(func(s string) string { return strings.Replace(s, `"more":1`, `"more":1.0`, 1) }), errPassForm},
		"negative steps":        {first(func(s *passStep) { s.More = -1 }), errPassForm},
		"too many steps":        {first(func(s *passStep) { s.More = 3 }), errPassForm},
		"a group of machines":   {first(func(s *passStep) { s.Where = "group:db" }), errPassForm},
		"every service":         {first(func(s *passStep) { s.Service = "*" }), errPassForm},
		"a group's":             {first(func(s *passStep) { s.Who = "group:ci" }), errPassForm},
		"no id":                 {first(func(s *passStep) { s.ID = "" }), errPassForm},
		"a grant's id":          {first(func(s *passStep) { s.ID = "r-12345678" }), errPassForm},
		"no key":                {first(func(s *passStep) { s.Key = "" }), errPassForm},
		"never signed":          {first(func(s *passStep) { s.At = time.Time{} }), errPassForm},
		"starts before":         {first(func(s *passStep) { s.NB = s.At.Add(-time.Second) }), errPassForm},
		"ends before":           {first(func(s *passStep) { s.Until = s.NB }), errPassForm},
		"one id twice":          {chain(t, one, passLink{g.ben, g.step(1, g.cem, 0)}), errPassForm},
		"no-life-cap":           {first(func(s *passStep) { s.Until = s.At.Add(MaxGrantFor + time.Second) }), errPassLife},
		"another organisation":  {first(func(s *passStep) { s.OrgID = "other" }), errPassOrg},
		"no organisation":       {first(func(s *passStep) { s.VOrg = "v" }), errPassForm},
		"an outsider's command": {first(func(s *passStep) { s.VOrg, s.Who = strings.Repeat("a", 64), "key:claude" }), errPassAway},
		"no name":               {first(func(s *passStep) { s.Who = "key:" }), errPassForm},
		"a name of two words":   {first(func(s *passStep) { s.Who = "key:a b" }), errPassForm},
		"a day of a command":    {first(func(s *passStep) { s.Who, s.Until = "key:claude", s.At.Add(maxRunFor+time.Second) }), errPassRunLife},
		"link-unchecked":        {chain(t, one, passLink{g.cem, g.step(2, g.dan, 0)}), errPassLink},
		"up-unchecked":          {mustJSON(t, []SignedAct{other[0], acts(good)[1]}), errPassLink},
		"up-body-only":          {mustJSON(t, []SignedAct{dans[0], acts(good)[1]}), errPassLink},
		"first-has-parent":      {mustJSON(t, acts(good)[1:]), errPassLink},
		"a changed body": {mustJSON(t, []SignedAct{func() SignedAct {
			a := acts(good)[0]
			a.Body = []byte(strings.Replace(string(a.Body), `"more":1`, `"more":2`, 1))
			return a
		}()}), errPassLink},
		"one-prefix": {func() []byte { // an approver's words, as a grant's are signed
			a := acts(chain(t, one))[0]
			a.Sig = ed25519.Sign(g.ana.key, append([]byte(GrantActPrefix), a.Body...))
			return mustJSON(t, []SignedAct{a})
		}(), errPassLink},
	} {
		if _, err := readPass(c.raw, g.o.orgID); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// A step is no approval either: a grant that carries one is refused.
	step := acts(chain(t, one))[0]
	gc := g.o.grantCert(t, g.ben.cert, g.ben.who, "machine:db-1", "pg", g.at.Add(time.Hour), mustJSON(t, step))
	if _, err := AdmitClient(g.o.ver, g.rules, []*x509.Certificate{g.ben.cert, g.o.iss, gc}, g.self, []string{"pg"}, g.at); err == nil {
		t.Error("a step was taken for an approver's grant")
	}
}

// The carrier says the pass and nothing else, and a pass only its holder's
// session presents.
func TestPassCarrier(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	raw := chain(t, passLink{g.ana, g.step(1, g.ben, 0)})
	if _, _, err := g.open(t, g.cem, raw, g.at); !errors.Is(err, errPassHolder) {
		t.Fatalf("cem with ben's pass: %v", err)
	}
	stolen := []*x509.Certificate{g.cem.cert, g.o.iss, g.carrier(t, g.ben, raw)} // the very certificate ben presented to a hostile machine
	if _, err := AdmitClient(g.o.ver, g.rules, stolen, g.self, []string{"pg"}, g.at); !errors.Is(err, errPassHolder) {
		t.Fatalf("cem with ben's carrier: %v", err)
	}
	c := g.carrier(t, g.ben, raw)
	for name, edit := range map[string]func(){
		"another path":   func() { c.URIs[0].Path = passURIPath + "p-2" },
		"more in it":     func() { c.URIs[0].RawQuery += "&chain=x" },
		"another domain": func() { c.URIs[0].Host = Domain("other") },
		"two of them":    func() { c.URIs = append(c.URIs, c.URIs[0]) },
		"a name":         func() { c.DNSNames = []string{"db-1"} },
	} {
		c = g.carrier(t, g.ben, raw)
		edit()
		if _, err := passOf(c, g.o.orgID); !errors.Is(err, errPassForm) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for n, certs := range [][]*x509.Certificate{{g.ben.cert, g.carrier(t, g.ben, raw)}, {g.ben.cert, g.o.iss, g.carrier(t, g.ben, raw), g.carrier(t, g.ben, raw)}, {g.carrier(t, g.ben, raw), g.o.iss}} {
		if _, err := AdmitClient(g.o.ver, g.rules, certs, g.self, []string{"pg"}, g.at); err == nil {
			t.Errorf("chain %d of the wrong shape is let in", n)
		}
	}
}

// The certificate ana signed under has ended: the pass goes on by the
// organisation's status, which names her key under a newer one, and ends within
// the hour that status stands for once it does not, or names it as revoked, or
// the member log drops it, and at once when that newer one ends.
func TestPassOutlivesItsGiversCertificate(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	later := t0.Add(machineLife + time.Hour)
	s := g.step(1, g.ben, 0)
	s.Until = later.Add(48 * time.Hour).UTC()
	raw := chain(t, passLink{g.ana, s})
	ben := mint(t, func() *x509.Certificate {
		c := *g.ben.cert
		c.SerialNumber, c.NotBefore, c.NotAfter = serialNumber(t), later.Add(-time.Hour), later.Add(20*time.Hour)
		return &c
	}(), g.o.iss, g.ben.key.Public(), g.o.issKey) // ben's machine is on: renewed
	g.ben.cert = ben
	g.o.takeCRL(t, later)
	enc, err := orglog.EncodeKey(g.ana.cert.PublicKey)
	check(t, err)
	named := func(revoked bool) []any {
		return []any{map[string]any{"name": "ana-1", "key": enc, "revoked": revoked, "not_after": later.Add(20 * time.Hour)}}
	}
	ended := []any{map[string]any{"name": "ana-1", "key": enc, "not_after": later.Add(time.Second)}}
	for i, c := range []struct {
		name    string
		members []any
		ok      bool
	}{
		{"not named", []any{}, false},
		{"named", named(false), true},
		{"revoked", named(true), false},
		{"not renewed", ended, false},
		{"named again", named(false), true},
	} {
		at := later.Add(time.Duration(i+1) * time.Second)
		g.takeNaming(t, 1, at, c.members, "person:ana@acme.com")
		until, _, err := g.open(t, g.ben, raw, at)
		if (err == nil) != c.ok || !c.ok && !errors.Is(err, errPassMember) {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.ok && until.After(at.Add(RulesLife)) {
			t.Fatalf("%s: until %s, past the hour the status of %s stands for", c.name, until, at)
		}
		if _, _, err := g.open(t, g.ben, raw, at.Add(RulesLife)); err == nil {
			t.Fatalf("%s: let in an hour after the status, with none newer", c.name)
		}
	}
	g.o.ml.remove(g.ana.cert)
	_, err = g.o.ml.take(g.o.ver)
	check(t, err)
	if _, _, err := g.open(t, g.ben, raw, later.Add(6*time.Second)); !errors.Is(err, errPassMember) {
		t.Fatalf("ana's machine is out of the member log: %v", err)
	}
}

// What ends a pass ends a running session on it: at each change db-1 learns
// (a revoke by a giver who approves nothing, by somebody above, by the root;
// the giver's rule withdrawn; a holder in the middle removed) and at its
// end. A revoke by somebody below ends nothing.
func TestPassEndsARunningSession(t *testing.T) {
	t.Parallel()
	const s1, s2 = "p-0000000000000001", "p-0000000000000002"
	for name, c := range map[string]struct {
		learn func(t *testing.T, g *passOrg)
		cut   bool
	}{
		"the giver's revoke of the last step":  {func(t *testing.T, g *passOrg) { g.revoke(t, s2, g.ana) }, true},
		"the giver's revoke of the first step": {func(t *testing.T, g *passOrg) { g.revoke(t, s1, g.ana) }, true},
		"ben's own":                            {func(t *testing.T, g *passOrg) { g.revoke(t, s2, g.ben) }, true},
		"ben's of what ana gave":               {func(t *testing.T, g *passOrg) { g.revoke(t, s1, g.ben) }, false},
		"the rule withdrawn":                   {func(t *testing.T, g *passOrg) { g.take(t, 2, g.at.Add(time.Second), "person:dan@acme.com") }, true},
		"ben removed": {func(t *testing.T, g *passOrg) {
			g.o.ml.remove(g.ben.cert)
			_, err := g.o.ml.take(g.o.ver)
			check(t, err)
		}, true},
		"ana revoked": {func(t *testing.T, g *passOrg) { g.o.revoke(g.ana.cert); g.o.takeCRL(t, g.at) }, true},
		"nothing":     {func(*testing.T, *passOrg) {}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newPassOrg(t)
			raw := chain(t, passLink{g.ana, g.step(1, g.ben, 1)}, passLink{g.ben, g.step(2, g.cem, 0)})
			ask := func(at time.Time) (time.Time, error) { u, _, err := g.open(t, g.cem, raw, at); return u, err }
			until, err := ask(g.at)
			check(t, err)
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				clock := func() time.Time { return g.at.Add(time.Since(start)) }
				changed, done, cut := make(chan struct{}), make(chan struct{}), make(chan bool, 1)
				go orggossip.Hold(until, changed, func() <-chan struct{} { return nil }, ask, func(expired bool) { cut <- expired }, done, clock)
				time.Sleep(time.Minute) //nolint:forbidigo // the bubble's clock
				c.learn(t, g)
				close(changed)
				synctest.Wait()
				select {
				case expired := <-cut:
					if !c.cut || expired {
						t.Fatalf("cut (at its end: %v)", expired)
					}
					return
				default:
					if c.cut {
						t.Fatal("the session goes on")
					}
				}
				if expired := <-cut; !expired || clock().Before(until) || clock().After(until.Add(time.Minute)) {
					t.Fatalf("cut at %s (at its end: %v), want at %s", clock(), expired, until)
				}
			})
			if _, err := ask(g.at.Add(2 * time.Second)); (err != nil) != c.cut {
				t.Fatalf("a new session: %v", err)
			}
		})
	}
}

// revoke has db-1 handed m's revoke of step id, as a session peer or m's
// mailbox does; it is kept only because db-1 took a pass m signed.
func (g *passOrg) revoke(t testing.TB, id string, m passMan) {
	t.Helper()
	changed, err := KeepRevokes(t.TempDir(), g.o.ver, [][]byte{revokeAct(t, g.o.orgID, id, m.cert, m.key)})
	if err != nil || !changed {
		t.Fatalf("the revoke was not kept: %v %v", changed, err)
	}
}

// A newer list that does not name a revoked step does not bring it back
// (list-replaces), and the issuer's list ends one it names.
func TestPassRevokeOutlivesANewerList(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	raw := chain(t, passLink{g.ana, g.step(1, g.ben, 0)})
	_, _, err := g.open(t, g.ben, raw, g.at)
	check(t, err)
	g.revoke(t, "p-0000000000000001", g.ana)
	g.o.takeCRL(t, g.at.Add(time.Second))
	if _, _, err := g.open(t, g.ben, raw, g.at.Add(2*time.Second)); !errors.Is(err, errPassRevoked) {
		t.Fatalf("after a newer list: %v", err)
	}
	raw = chain(t, passLink{g.ana, g.step(2, g.ben, 0)})
	_, _, err = g.open(t, g.ben, raw, g.at.Add(2*time.Second))
	check(t, err)
	g.o.revoked = append(g.o.revoked, DirectSerial(g.o.orgID, "p-0000000000000002")) // a request somebody called so and gave back
	g.o.takeCRL(t, g.at.Add(2*time.Second))
	_, _, err = g.open(t, g.ben, raw, g.at.Add(2*time.Second))
	check(t, err)
	g.o.revoked = append(g.o.revoked, PassSerial(g.o.orgID, "p-0000000000000002", g.ben.id)) // ben, who uses it, signed one of that name and ended that
	g.o.takeCRL(t, g.at.Add(3*time.Second))
	_, _, err = g.open(t, g.ben, raw, g.at.Add(3*time.Second))
	check(t, err)
	before := len(g.o.revoked)
	for i, by := range []string{g.ana.id, ""} { // its giver, an admin
		at := g.at.Add(time.Duration(4+i) * time.Second)
		g.o.revoked = append(g.o.revoked[:before:before], PassSerial(g.o.orgID, "p-0000000000000002", by))
		g.o.takeCRL(t, at)
		if _, _, err := g.open(t, g.ben, raw, at); !errors.Is(err, errPassRevoked) {
			t.Fatalf("on the issuer's list, by %q: %v", by, err)
		}
	}
}

// A member who approves nothing makes this machine keep a revoke only once
// it took a pass that member signed, and then 64 at most.
func TestPassRevokesAreBounded(t *testing.T) {
	t.Parallel()
	g := newPassOrg(t)
	revokes := func(m passMan, n int) (rs [][]byte) {
		for i := range n {
			rs = append(rs, revokeAct(t, g.o.orgID, fmt.Sprintf("p-%016x", 100+i), m.cert, m.key))
		}
		return rs
	}
	if got := g.o.ver.admitRevokes(revokes(g.ana, 2)); len(got) != 0 {
		t.Fatalf("%d revokes of a member who gave nothing were taken", len(got))
	}
	_, _, err := g.open(t, g.ben, chain(t, passLink{g.ana, g.step(1, g.ben, 0)}), g.at)
	check(t, err)
	if got := g.o.ver.HeldApprovers(g.at); len(got) != 1 || got[0] != g.ana.id {
		t.Fatalf("the mailboxes followed: %v, want ana's", got)
	}
	if got := g.o.ver.admitRevokes(revokes(g.ana, maxPassRevokes+5)); len(got) != maxPassRevokes {
		t.Fatalf("%d revokes taken at once, want %d", len(got), maxPassRevokes)
	}
	_, err = KeepRevokes(t.TempDir(), g.o.ver, revokes(g.ana, maxPassRevokes-1))
	check(t, err)
	if got := g.o.ver.admitRevokes(revokes(g.ana, maxPassRevokes+5)); len(got) != 1 {
		t.Fatalf("%d revokes taken beside the %d held, want 1", len(got), maxPassRevokes-1)
	}
	if got := g.o.ver.admitRevokes(revokes(g.ben, 2)); len(got) != 0 {
		t.Fatalf("%d revokes of a holder who passed nothing on were taken", len(got))
	}
}

// passVector is one step's bytes, fixed: another implementation, and any
// later nfltr, signs and hashes exactly these.
type passVector struct {
	Name   string `json:"name"`
	Step   any    `json:"step"`
	Body   string `json:"body"`
	Signer string `json:"signer"` // orglog.KeyID of the key of seed
	Seed   []byte `json:"seed"`   // Ed25519
	Signed []byte `json:"signed"` // what the signature covers
	Sig    []byte `json:"sig"`
	Up     string `json:"up"` // what the next step's up says of this one
}

const passVectorsFile = "testdata/pass_vectors.json"

func passVectors(t *testing.T) []passVector {
	at := time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	key := func(b byte) (ed25519.PrivateKey, []byte, string) {
		seed := make([]byte, ed25519.SeedSize)
		for i := range seed {
			seed[i] = b
		}
		k := ed25519.NewKeyFromSeed(seed)
		id, err := orglog.KeyID(k.Public())
		check(t, err)
		return k, seed, id
	}
	_, _, k2 := key(2)
	_, _, k3 := key(3)
	first := passStep{OrgID: "acme1234", ID: "p-00112233445566778899aabbccddeeff", Who: "person:ben@acme.example", Where: "machine:db-1", Service: "pg", Key: k2, At: at, NB: at, Until: at.Add(4 * time.Hour), More: 1}
	next := passStep{OrgID: "acme1234", ID: "p-ffeeddccbbaa99887766554433221100", Who: "machine:cem-1", Where: "machine:db-1", Service: "pg", Key: k3, At: at.Add(time.Minute), NB: at.Add(time.Minute)}
	var out []passVector
	up := ""
	for i, s := range []passStep{first, next} {
		s.Up = up
		k, seed, id := key(byte(i + 1))
		body := mustJSON(t, s)
		signed := append([]byte(passPrefix), body...)
		up = passUp(id, body)
		out = append(out, passVector{Name: []string{"a first step, one more may follow", "the step under it, no end written"}[i], Step: s, Body: string(body),
			Signer: id, Seed: seed, Signed: signed, Sig: ed25519.Sign(k, signed), Up: up})
	}
	return out
}

// The bytes of a step are what testdata/pass_vectors.json says
// (PASS_VECTORS=write writes it).
func TestPassVectors(t *testing.T) {
	t.Parallel()
	got, err := json.MarshalIndent(passVectors(t), "", "  ")
	check(t, err)
	got = append(got, '\n')
	if os.Getenv("PASS_VECTORS") == "write" {
		check(t, os.WriteFile(passVectorsFile, got, 0o600))
	}
	want, err := os.ReadFile(passVectorsFile)
	check(t, err)
	if string(want) != string(got) {
		t.Fatalf("the bytes of a step changed:\n%s", got)
	}
}

// FuzzReadPass: whatever the bytes, a pass the reader takes is the one form
// of what it read, its steps hang together, and it opens nothing for a key
// it does not name, nor past any of its ends. Each worker of a fuzz run
// makes its own keys, so the organisation's name is fixed and what the
// machine knows is built from the pass itself: all is well with everybody
// it names.
func FuzzReadPass(f *testing.F) {
	const org = "acme1234"
	g := newPassOrg(f)
	of := func(id int, m passMan, more int) passStep { s := g.step(id, m, more); s.OrgID = org; return s }
	for _, raw := range [][]byte{nil, []byte("[]"), []byte(`[{"body":"","sig":""}]`),
		chain(f, passLink{g.ana, of(1, g.ben, 0)}),
		chain(f, passLink{g.ana, of(1, g.ben, 2)}, passLink{g.ben, of(2, g.cem, 1)}, passLink{g.cem, of(3, g.dan, 0)})} {
		f.Add(raw, uint16(1))
	}
	f.Fuzz(func(t *testing.T, raw []byte, minutes uint16) {
		p, err := readPass(raw, org)
		if err != nil {
			if len(p.steps) != 0 {
				t.Fatal("refused, and yet read")
			}
			return
		}
		facts := g.facts(g.ben)
		facts.now = p.steps[0].NB.Add(time.Duration(minutes) * time.Minute)
		far := facts.now.Add(1000 * time.Hour)
		facts.giverUntil, facts.list = far, far
		facts.members[p.signers[0]] = passMember{who: "person:ana@acme.com", until: far}
		for _, s := range p.steps {
			facts.members[s.Key] = passMember{who: s.Who, until: far}
			facts.holder = s.Key
		}
		facts.services = []string{p.steps[0].Service}
		until, err := p.admit(facts)
		if err == nil {
			for i, s := range p.steps {
				if !facts.now.Before(s.end()) || until.After(s.end()) || len(p.steps)-1-i > s.More || i > 0 && p.steps[i-1].Key != p.signers[i] {
					t.Fatalf("let in past step %d: %+v", i, s)
				}
			}
		} else if len(p.steps) == 1 && facts.now.Before(p.steps[0].end()) && p.steps[0].Where == "machine:db-1" {
			t.Fatalf("one good step, refused: %v", err)
		}
		facts.holder = "someone"
		if _, err := p.admit(facts); err == nil {
			t.Fatal("let in a key the pass does not name")
		}
	})
}

func signWith(m passMan, prefix string, body []byte) []byte {
	return ed25519.Sign(m.key, append([]byte(prefix), body...))
}

func nameOf(cn string) pkix.Name { return pkix.Name{CommonName: cn} }

// selfSigned is the certificate a command's key signs for itself, as with
// changes it.
func selfSigned(t testing.TB, with func(*x509.Certificate)) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "key:claude"}, NotBefore: t0, NotAfter: t0.Add(100 * time.Hour)}
	if with != nil {
		with(tm)
	}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, pub, key)
	check(t, err)
	c, err := x509.ParseCertificate(der)
	check(t, err)
	return c, key
}

// A command's own key signs its certificate, so that names the command and
// nothing else: the service and the audit read whom it names.
func TestACommandsCertificateNamesTheCommandAlone(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		with func(*x509.Certificate)
		who  string
		ok   bool
	}{
		"as nfltr makes it": {nil, "key:claude", true},
		"a person":          {func(c *x509.Certificate) { c.EmailAddresses = []string{"ceo@acme.com"} }, "key:claude", false},
		"a group":           {func(c *x509.Certificate) { c.Subject.OrganizationalUnit = []string{"ops"} }, "key:claude", false},
		"a host":            {func(c *x509.Certificate) { c.DNSNames = []string{"db-1"} }, "key:claude", false},
		"an address":        {func(c *x509.Certificate) { c.IPAddresses = []net.IP{{127, 0, 0, 1}} }, "key:claude", false},
		"a machine id":      {func(c *x509.Certificate) { c.URIs = []*url.URL{{Scheme: "nfltr", Host: "x", Path: "/m"}} }, "key:claude", false},
		"another command":   {nil, "key:psql", false},
	} {
		x := newPassOrg(t)
		leaf, key := selfSigned(t, c.with)
		m := x.ana
		m.cert, m.key = leaf, key
		m.id, _ = orglog.KeyID(leaf.PublicKey)
		s := x.step(1, m, 0)
		s.Who = c.who
		_, err := AdmitClient(x.o.ver, x.rules, []*x509.Certificate{leaf, passCarrierOf(t, x.o.orgID, s.ID, leaf, key, chain(t, passLink{x.ana, s}))}, x.self, []string{"pg"}, x.at)
		if c.ok && err != nil || !c.ok && !errors.Is(err, errPassRun) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
