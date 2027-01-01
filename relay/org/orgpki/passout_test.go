// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// outStep is one step of a pass: by signs for_'s key, of organisation vorg.
type outStep struct {
	id       string
	by, for_ member
	vorg     string
	more     int
	until    time.Time
}

func (o *grantOrg) outChain(t *testing.T, at time.Time, steps ...outStep) []byte {
	t.Helper()
	var acts []GrantRequest
	up := ""
	for _, s := range steps {
		key, err := orglog.KeyID(s.for_.cert.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"org_id":%q,"id":%q,"who":"person:x@y.example","where":"machine:crm","service":"web","key":%q`, o.iss.OrgID(), s.id, key)
		if s.vorg != "" {
			body += fmt.Sprintf(`,"vorg":%q`, s.vorg)
		}
		body += fmt.Sprintf(`,"at":%q,"nb":%q,"until":%q`, at.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339), s.until.UTC().Format(time.RFC3339))
		if s.more > 0 {
			body += fmt.Sprintf(`,"more":%d`, s.more)
		}
		if up != "" {
			body += fmt.Sprintf(`,"up":%q`, up)
		}
		body += "}"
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

// outRig is a customer whose rule lets alice pass crm/web on, to outsiders
// too, and a vendor with eve and fay.
type outRig struct {
	*grantOrg
	v        *org
	eve, fay member
	vorg     string
	genesis  string
	at       time.Time
	until    time.Time
}

func newOutRig(t *testing.T) *outRig {
	t.Helper()
	r := &outRig{grantOrg: newGrantOrg(t), v: newOrg(t), at: t0.Add(time.Minute)}
	r.until = r.at.Add(2 * time.Hour)
	r.holdLog(t)
	r.eve, r.fay = r.v.member(t, "eve-1", "eve@vendor.example", "web"), r.v.member(t, "fay-1", "fay@vendor.example", "web")
	r.vorg, r.genesis = r.v.vlog.log.Org(), string(r.v.vlog.log.Lines()[0])
	r.rules(t, 2, 2, true)
	return r
}

func (r *outRig) rules(t *testing.T, number int64, pass int, outside bool) {
	t.Helper()
	sp, err := SignPolicy(r.root, orgid.Policy{OrgID: r.iss.OrgID(), Number: number, Rules: []orgid.Rule{{Who: "person:alice@acme.com", Where: "machine:crm", Service: "web", Pass: pass, Outside: outside}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.iss.TakePolicy(sp, r.at); err != nil {
		t.Fatal(err)
	}
}

// send is m's act a carrying the pass raw.
func (r *outRig) send(t *testing.T, m member, a GrantAct, raw []byte, at time.Time) (GrantAnswer, error) {
	t.Helper()
	a.OrgID = r.iss.OrgID()
	q, err := SignGrant(a, m.key, m.cert.Raw, at)
	if err != nil {
		t.Fatal(err)
	}
	q.Req = raw
	return r.iss.ApplyGrant(q, at)
}

// removed has alice's machine leave the organisation, by its log.
func (r *outRig) removed(t *testing.T, m member) {
	t.Helper()
	key, err := orglog.KeyID(m.cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	r.vlog.sign(t, r.root, orglog.OpMachineRemove, orglog.MachineRemove{Key: key})
	r.holdLog(t)
}

func (r *outRig) pass(id string) GrantAct {
	return GrantAct{Act: GrantPass, ID: id, VOrg: r.vorg, Genesis: r.genesis}
}

// listed is the status's line of pass id at at, nil when it has none.
func (r *outRig) listed(t *testing.T, id string, at time.Time) *StatusGrant {
	t.Helper()
	for _, g := range r.status(t, at).Grants {
		if g.Request == id {
			return &g
		}
	}
	return nil
}

// The status names the pass that alice gave the vendor's eve, with the
// organisation id the relay knows the vendor by, until it ends; an issuer
// opened again does too. A pass of bob's that stands on hers is listed as well.
func TestAPassOutOfTheOrganisationIsListed(t *testing.T) {
	t.Parallel()
	r := newOutRig(t)
	raw := r.outChain(t, r.at, outStep{passA, r.alice, r.eve, r.vorg, 1, r.until})
	for range 2 { // sent again: no second line
		if a, err := r.send(t, r.alice, r.pass(passA), raw, r.at); err != nil || a.Request != passA {
			t.Fatalf("%+v, %v", a, err)
		}
	}
	two := r.outChain(t, r.at, outStep{"p-00000000000000cc", r.alice, r.bob, "", 1, r.until}, outStep{passB, r.bob, r.eve, r.vorg, 0, r.at.Add(time.Hour)})
	if _, err := r.send(t, r.bob, r.pass(passB), two, r.at); err != nil {
		t.Fatal(err)
	}
	r.restart(t)
	r.holdLog(t)
	g := r.listed(t, passA, r.at)
	if g == nil || g.VID != r.v.iss.OrgID() || g.VOrg != r.vorg || g.Where != "machine:crm" || g.Service != "web" || g.By != "alice@acme.com" || !g.Until.Equal(r.until) || g.Cert != nil {
		t.Fatalf("listed as %+v", g)
	}
	if n := len(r.status(t, r.at).Grants); n != 2 {
		t.Errorf("%d lines for two passes", n)
	}
	if r.listed(t, passB, r.at) == nil {
		t.Error("bob's is not listed")
	}
	if r.listed(t, passB, r.at.Add(time.Hour)) != nil || r.listed(t, passA, r.until.Add(-time.Second)) == nil || r.listed(t, passA, r.until) != nil {
		t.Error("not listed until its end, and no longer")
	}
}

// Nothing else is listed: a pass no rule lets out, one of a stranger or of
// another giver, a colleague's, one that names another organisation than the
// act (PassVendor.tla ListHeld, lists-unsigned; passvendor.pv 13).
func TestAPassTheIssuerDoesNotList(t *testing.T) {
	t.Parallel()
	one := func(r *outRig) []byte {
		return r.outChain(t, r.at, outStep{passA, r.alice, r.eve, r.vorg, 1, r.until})
	}
	byBob := func(r *outRig) []byte {
		return r.outChain(t, r.at, outStep{passB, r.alice, r.bob, "", 1, r.until}, outStep{passA, r.bob, r.eve, r.vorg, 0, r.until})
	}
	for name, c := range map[string]struct {
		by   func(r *outRig) member
		edit func(r *outRig, a *GrantAct) []byte
		want string
	}{
		"a rule for colleagues": {nil, func(r *outRig, _ *GrantAct) []byte { r.rules(t, 3, 2, false); return one(r) }, "--outside"},
		"no rule of bob's": {func(r *outRig) member { return r.bob }, func(r *outRig, _ *GrantAct) []byte {
			return r.outChain(t, r.at, outStep{passA, r.bob, r.eve, r.vorg, 0, r.until})
		}, "--outside"},
		"sent by bob": {func(r *outRig) member { return r.bob }, func(r *outRig, _ *GrantAct) []byte { return one(r) }, "another machine signed that pass"},
		"sent by eve": {func(r *outRig) member { return r.eve }, func(r *outRig, _ *GrantAct) []byte { return one(r) }, "not in the issuer's log"},
		"a colleague's": {nil, func(r *outRig, _ *GrantAct) []byte {
			return r.outChain(t, r.at, outStep{passA, r.alice, r.bob, "", 0, r.until})
		}, "not one nfltr made"},
		"with fay's step": {nil, func(r *outRig, _ *GrantAct) []byte {
			return r.outChain(t, r.at, outStep{passA, r.alice, r.eve, r.vorg, 1, r.until}, outStep{passB, r.eve, r.fay, r.vorg, 0, r.until})
		}, "not one nfltr made"},
		"another id":      {nil, func(r *outRig, a *GrantAct) []byte { a.ID = passB; return one(r) }, "another pass than it carries"},
		"another genesis": {nil, func(r *outRig, a *GrantAct) []byte { a.Genesis = string(r.vlog.log.Lines()[0]); return one(r) }, "not the genesis entry"},
		"this organisation as the other": {nil, func(r *outRig, a *GrantAct) []byte {
			a.VOrg, a.Genesis = r.vlog.log.Org(), string(r.vlog.log.Lines()[0])
			return r.outChain(t, r.at, outStep{passA, r.alice, r.bob, a.VOrg, 0, r.until})
		}, "calls this organisation another one"},
		"over": {nil, func(r *outRig, _ *GrantAct) []byte {
			return r.outChain(t, r.at.Add(-time.Hour), outStep{passA, r.alice, r.eve, r.vorg, 0, r.at})
		}, "it has ended"},
		"more often than the rule says": {func(r *outRig) member { return r.bob }, func(r *outRig, _ *GrantAct) []byte { r.rules(t, 3, 1, true); return byBob(r) }, "--pass-on 2 --outside"},
		"no steps":                      {nil, func(r *outRig, _ *GrantAct) []byte { return []byte("[]") }, "not one nfltr made"},
	} {
		r := newOutRig(t)
		a, by := r.pass(passA), r.alice
		raw := c.edit(r, &a)
		if c.by != nil {
			by = c.by(r)
		}
		_, err := r.send(t, by, a, raw, r.at)
		if err == nil || !strings.Contains(err.Error(), c.want) || len(r.status(t, r.at).Grants) != 0 {
			t.Errorf("%s: %v, %d listed", name, err, len(r.status(t, r.at).Grants))
		}
	}
}

// A listed pass leaves the status with what it stands on: alice's or an
// admin's revoke, her removal, the rule's word on outsiders; a revoke before
// the pass was sent keeps it out (PassVendor.tla lists-revoked).
func TestAListedPassGoesWithWhatItStandsOn(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(r *outRig, raw []byte) error{
		"alice's revoke":   func(r *outRig, raw []byte) error { return r.endPass(t, &r.alice, passA, raw, r.at) },
		"the owner's":      func(r *outRig, _ []byte) error { return r.endPass(t, nil, passA, nil, r.at) },
		"the rule":         func(r *outRig, _ []byte) error { r.rules(t, 3, 2, false); return nil },
		"alice's removal":  func(r *outRig, _ []byte) error { r.removed(t, r.alice); return nil },
		"alice's machine":  func(r *outRig, _ []byte) error { return r.iss.Revoke("alice-mac", r.at) }, // the log's removal waits for the root
		"nothing (listed)": func(*outRig, []byte) error { return nil },
	} {
		r := newOutRig(t)
		raw := r.outChain(t, r.at, outStep{passA, r.alice, r.eve, r.vorg, 1, r.until})
		if _, err := r.send(t, r.alice, r.pass(passA), raw, r.at); err != nil {
			t.Fatal(err)
		}
		if err := end(r, raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := r.listed(t, passA, r.at) != nil; got != (name == "nothing (listed)") {
			t.Errorf("%s: listed %v", name, got)
		}
	}
	r := newOutRig(t)
	two := r.outChain(t, r.at, outStep{passB, r.alice, r.bob, "", 1, r.until}, outStep{passA, r.bob, r.eve, r.vorg, 0, r.until})
	if _, err := r.send(t, r.bob, r.pass(passA), two, r.at); err != nil {
		t.Fatal(err)
	}
	if r.removed(t, r.bob); r.listed(t, passA, r.at) != nil {
		t.Error("bob, whom alice passed it to and who passed it on, is gone, and his pass listed")
	}
	for name, end := range map[string]func(two []byte) error{
		"alice":     func(two []byte) error { return r.endPass(t, &r.alice, passB, two, r.at) },
		"the owner": func([]byte) error { return r.endPass(t, nil, passB, nil, r.at) },
	} {
		r = newOutRig(t)
		two = r.outChain(t, r.at, outStep{passB, r.alice, r.bob, "", 1, r.until}, outStep{passA, r.bob, r.eve, r.vorg, 0, r.until})
		if _, err := r.send(t, r.bob, r.pass(passA), two, r.at); err != nil {
			t.Fatal(err)
		}
		if err := end(two); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.listed(t, passA, r.at) != nil {
			t.Errorf("%s ended the step to bob, and what he passed on is listed", name)
		}
	}
	r = newOutRig(t)
	raw := r.outChain(t, r.at, outStep{passA, r.alice, r.eve, r.vorg, 1, r.until})
	if err := r.endPass(t, &r.alice, passA, raw, r.at); err != nil {
		t.Fatal(err)
	}
	if _, err := r.send(t, r.alice, r.pass(passA), raw, r.at); err == nil || !strings.Contains(err.Error(), "it is revoked") {
		t.Errorf("sent after its revoke: %v", err)
	}
}

// Eve ends the step she signed for fay, below a pass listed here, and
// nothing else: not the one she was given, not one under a pass this issuer
// never listed, and fay ends none (passvendor.pv 12; PassVendor.tla Tell).
func TestTheVendorsEngineerEndsHerColleaguesPass(t *testing.T) {
	t.Parallel()
	r := newOutRig(t)
	first := outStep{passA, r.alice, r.eve, r.vorg, 1, r.until}
	raw := r.outChain(t, r.at, first, outStep{passB, r.eve, r.fay, r.vorg, 0, r.until})
	end := func(m member, id string, chain []byte) error {
		_, err := r.send(t, m, GrantAct{Act: GrantRevoke, ID: id, VOrg: r.vorg, Genesis: r.genesis}, chain, r.at)
		return err
	}
	if err := end(r.eve, passB, raw); err == nil {
		t.Error("taken for a pass that was never listed")
	}
	if _, err := r.send(t, r.alice, r.pass(passA), r.outChain(t, r.at, first), r.at); err != nil {
		t.Fatal(err)
	}
	other := first
	other.until = r.until.Add(time.Hour) // alice's other words of that id, never sent here
	for name, c := range map[string]struct {
		by  member
		id  string
		raw []byte
	}{
		"fay, the one she uses":      {r.fay, passB, raw},
		"eve, the one she was given": {r.eve, passA, raw},
		"eve, with no pass":          {r.eve, passB, nil},
		"eve, under another":         {r.eve, passB, r.outChain(t, r.at, other, outStep{passB, r.eve, r.fay, r.vorg, 0, r.until})},
	} {
		if err := end(c.by, c.id, c.raw); err == nil || !strings.Contains(err.Error(), "that machine gave no pass") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if r.passListed(t, passB, &r.eve, r.at) {
		t.Fatal("on the list before eve ended it")
	}
	if err := end(r.eve, passB, raw); err != nil {
		t.Fatal(err)
	}
	r.restart(t)
	r.holdLog(t)
	if !r.passListed(t, passB, &r.eve, r.until.Add(-time.Second)) || r.listed(t, passA, r.at) == nil {
		t.Error("fay's step is not on the list, or eve's pass is gone from the status")
	}
	if err := end(r.eve, passB, raw); err == nil || !strings.Contains(err.Error(), "revoked already") {
		t.Errorf("again: %v", err)
	}
}

// What one giver, all of them and one other organisation may have on the
// lists; a pass that ended makes room, and an ended step stays on the list no
// longer than the pass it stands on.
func TestAPassesBoundsAtTheIssuer(t *testing.T) {
	t.Parallel()
	r := newOutRig(t)
	id := func(n int) string { return fmt.Sprintf("p-%016x", n) }
	give := func(by member, n int, until, at time.Time) error {
		to := r.eve
		if n == 1 {
			to = r.fay
		}
		_, err := r.send(t, by, r.pass(id(n)), r.outChain(t, at, outStep{id(n), by, to, r.vorg, 1, until}), at)
		return err
	}
	if err := give(r.alice, 0, r.until, r.at); err != nil {
		t.Fatal(err)
	}
	if err := give(r.alice, 0, r.until.Add(time.Hour), r.at); err == nil || !strings.Contains(err.Error(), "of that id is listed already") {
		t.Errorf("another pass of an id that is listed: %v", err)
	}
	for n := 1; n < maxPassesOutOfOne; n++ {
		if err := give(r.alice, n, r.at.Add(time.Hour), r.at); err != nil {
			t.Fatalf("pass %d: %v", n, err)
		}
	}
	if err := give(r.alice, 999, r.until, r.at); err == nil || !strings.Contains(err.Error(), "wait until one ends") {
		t.Errorf("one more than one giver has: %v", err)
	}

	below := func(n int, until time.Time) error { // eve ends a step of hers for fay, below alice's first
		chain := r.outChain(t, r.at, outStep{id(0), r.alice, r.eve, r.vorg, 1, r.until}, outStep{id(n), r.eve, r.fay, r.vorg, 0, until})
		_, err := r.send(t, r.eve, GrantAct{Act: GrantRevoke, ID: id(n), VOrg: r.vorg, Genesis: r.genesis}, chain, r.at)
		return err
	}
	for n := range maxOutsideRevokes {
		if err := below(1000+n, r.until.Add(time.Hour)); err != nil {
			t.Fatalf("revoke %d: %v", n, err)
		}
	}
	if err := below(2000, r.until); err == nil || !strings.Contains(err.Error(), "the most the list holds of one") {
		t.Errorf("one more than one pass has below it: %v", err)
	}
	// The room is the pass's, not a key's: eve makes more of those than any bound.
	stranger := r.fay
	mid := outStep{id(4000), r.eve, stranger, r.vorg, 0, r.until}
	deep := r.outChain(t, r.at, outStep{id(0), r.alice, r.eve, r.vorg, 1, r.until}, mid, outStep{id(4001), stranger, r.eve, r.vorg, 0, r.until})
	if _, err := r.send(t, stranger, GrantAct{Act: GrantRevoke, ID: id(4001), VOrg: r.vorg, Genesis: r.genesis}, deep, r.at); err == nil || !strings.Contains(err.Error(), "that machine gave no pass") {
		t.Errorf("a step past what alice allowed: %v", err)
	}
	r.restart(t) // by the log alone
	r.holdLog(t)
	if err := below(2000, r.until); err == nil || !strings.Contains(err.Error(), "the most the list holds of one") {
		t.Errorf("one more below the pass, after a restart: %v", err)
	}
	r.iss.mu.Lock()
	held := maps.Clone(r.iss.grants.passes)
	for n := range maxOutsideRevokesOfOrg - maxOutsideRevokes { // her colleagues ended the rest
		r.iss.grants.passes[fmt.Sprint(n)] = passRevoke{id: fmt.Sprint(n), key: fmt.Sprint(n), by: held[id(1000)+" "+keyOf(t, r.eve)].by, until: r.until}
	}
	r.iss.mu.Unlock()
	fays := func(n int) error { // a step below fay's own pass from alice
		chain := r.outChain(t, r.at, outStep{id(1), r.alice, r.fay, r.vorg, 1, r.at.Add(time.Hour)}, outStep{id(n), r.fay, r.eve, r.vorg, 0, r.at.Add(time.Hour)})
		_, err := r.send(t, r.fay, GrantAct{Act: GrantRevoke, ID: id(n), VOrg: r.vorg, Genesis: r.genesis}, chain, r.at)
		return err
	}
	if err := fays(2001); err == nil || !strings.Contains(err.Error(), "the most the list holds of one") {
		t.Errorf("one more than one organisation ends: %v", err)
	}
	r.iss.mu.Lock()
	r.iss.grants.passes = held
	r.iss.mu.Unlock()
	if err := fays(2001); err != nil {
		t.Errorf("eve took the room of fay, her colleague: %v", err)
	}
	if p := r.iss.grants.passes[id(1000)+" "+keyOf(t, r.eve)]; !p.until.Equal(r.until) {
		t.Errorf("the ended step is listed until %s, the pass above it ends %s", p.until, r.until)
	}

	later := r.at.Add(time.Hour)
	if err := give(r.alice, 3000, r.until, later); err != nil {
		t.Errorf("once some ended: %v", err)
	}
	r.iss.mu.Lock()
	for n := range maxPassesOut {
		r.iss.grants.out[fmt.Sprint(n)] = &passOut{GrantEntry: GrantEntry{ID: fmt.Sprint(n), By: fmt.Sprint(n), Until: r.until}}
	}
	r.iss.mu.Unlock()
	if err := give(r.alice, 3001, r.until, later); err == nil || !strings.Contains(err.Error(), "the most the issuer lists") {
		t.Errorf("one more than the issuer lists: %v", err)
	}
}

// A giver sends the issuer so many passes in a day, ended ones too: each stays
// in its log. An ended one is kept no longer than it counts.
func TestAGiversPassesInADay(t *testing.T) {
	t.Parallel()
	r := newOutRig(t)
	give := func(n int, at time.Time) error {
		id := fmt.Sprintf("p-%016x", n)
		_, err := r.send(t, r.alice, r.pass(id), r.outChain(t, at, outStep{id, r.alice, r.eve, r.vorg, 0, at.Add(time.Second)}), at)
		return err
	}
	for n := range MaxRequestsADay {
		if err := give(n, r.at.Add(time.Duration(n)*time.Second)); err != nil {
			t.Fatalf("pass %d: %v", n, err)
		}
	}
	soon := r.at.Add(time.Hour)
	for _, when := range []string{"", ", once the issuer restarted"} {
		if err := give(9000, soon); err == nil || !strings.Contains(err.Error(), "pass it on again later") {
			t.Errorf("one more in a day%s: %v", when, err)
		}
		r.restart(t)
		r.holdLog(t)
	}
	for at, kept := range map[time.Duration]int{OrderLife - time.Second: MaxRequestsADay + 1, OrderLife + 9*time.Second: MaxRequestsADay - 9} {
		r.restart(t)
		id, late := "p-ffffffffffffffff", r.at.Add(at)
		raw := r.outChain(t, late, outStep{id, r.alice, r.eve, r.vorg, 0, late.Add(time.Hour)})
		r.iss.grants.applyPass(Entry{Time: late, Act: ActGrantPass, Grant: &GrantEntry{ID: id, Until: late.Add(time.Hour), Req: string(raw)}}, r.iss.OrgID())
		if len(r.iss.grants.out) != kept {
			t.Errorf("%s later: %d kept, want %d", at, len(r.iss.grants.out), kept)
		}
	}
}

// A pass dated ahead of the issuer's clock would outlive today's revoke: it is
// not listed, and the revoke of one signed now lasts as long as it can run.
func TestAPassSignedForDaysToComeIsNotListed(t *testing.T) {
	t.Parallel()
	for ahead, ok := range map[time.Duration]bool{0: true, ClockSkew: true, ClockSkew + time.Second: false, 8 * 24 * time.Hour: false} {
		r := newOutRig(t)
		at := r.at.Add(ahead)
		until := at.Add(MaxGrantFor)
		_, err := r.send(t, r.alice, r.pass(passA), r.outChain(t, at, outStep{passA, r.alice, r.eve, r.vorg, 0, until}), r.at)
		if ok != (err == nil) || !ok && !strings.Contains(err.Error(), "signed for a time to come") {
			t.Errorf("%s ahead: %v", ahead, err)
		}
		if !ok {
			continue
		}
		if err := r.endPass(t, nil, passA, nil, r.at); err != nil {
			t.Fatal(err)
		}
		if p := r.iss.grants.passes[passA+" "]; p.until.Before(until) {
			t.Errorf("%s ahead: the owner's revoke is on the list until %s, the pass runs until %s", ahead, p.until, until)
		}
	}
}

// A restore from a copy that does not know a revoke takes it from the
// published list: the pass it ended stays out of the status.
func TestARestoredIssuerListsNoEndedPass(t *testing.T) {
	t.Parallel()
	for _, own := range []bool{true, false} {
		r := newOutRig(t)
		raw := r.outChain(t, r.at, outStep{passA, r.alice, r.eve, r.vorg, 1, r.at.Add(100 * time.Hour)})
		if _, err := r.send(t, r.alice, r.pass(passA), raw, r.at); err != nil {
			t.Fatal(err)
		}
		older := slices.Clone(r.lines)
		by, sent := &r.alice, raw
		if !own {
			by, sent = nil, nil // the owner's
		}
		if err := r.endPass(t, by, passA, sent, r.at); err != nil {
			t.Fatal(err)
		}
		pub := r.holds(t, r.published(t, r.at))
		pub.Log = r.iss.MemberLog()
		r.lines = older
		r.restart(t)
		r.holdLog(t)
		at := r.at.Add(3 * time.Hour)
		if _, err := r.iss.Restore(pub, at); err != nil {
			t.Fatal(err)
		}
		if on, listed := r.passListed(t, passA, by, at), r.listed(t, passA, at) != nil; !on || listed {
			t.Errorf("alice's own revoke %v, after the restore: on the list %v, in the status %v", own, on, listed)
		}
	}
}

func keyOf(t *testing.T, m member) string {
	t.Helper()
	k, err := orglog.KeyID(m.cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Two keys that sign below one pass share its room (maxOutsideRevokes).
func TestKeysBelowAPassShareItsRoom(t *testing.T) {
	t.Parallel()
	r := newOutRig(t)
	r.rules(t, 7, 3, true)
	id := func(n int) string { return fmt.Sprintf("p-%016x", n) }
	top := outStep{passA, r.alice, r.eve, r.vorg, 2, r.until}
	if _, err := r.send(t, r.alice, r.pass(passA), r.outChain(t, r.at, top), r.at); err != nil {
		t.Fatal(err)
	}
	end := func(n int) error { // by eve and fay in turn
		if n%2 == 0 {
			chain := r.outChain(t, r.at, top, outStep{id(n), r.eve, r.fay, r.vorg, 0, r.until})
			_, err := r.send(t, r.eve, GrantAct{Act: GrantRevoke, ID: id(n), VOrg: r.vorg, Genesis: r.genesis}, chain, r.at)
			return err
		}
		chain := r.outChain(t, r.at, top, outStep{passB, r.eve, r.fay, r.vorg, 1, r.until}, outStep{id(n), r.fay, r.eve, r.vorg, 0, r.until})
		_, err := r.send(t, r.fay, GrantAct{Act: GrantRevoke, ID: id(n), VOrg: r.vorg, Genesis: r.genesis}, chain, r.at)
		return err
	}
	for n := range maxOutsideRevokes {
		if err := end(100 + n); err != nil {
			t.Fatalf("revoke %d: %v", n, err)
		}
	}
	for n := range 2 {
		if err := end(500 + n); err == nil || !strings.Contains(err.Error(), "the most the list holds of one: whoever gave pass "+passA+" can end it") {
			t.Errorf("one more, by key %d: %v", n, err)
		}
	}
}
