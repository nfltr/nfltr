// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"crypto/x509"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// outOrg is passOrg, whose rule lets ana pass db-1/pg on to outsiders, and
// two other organisations: the vendor v, with eve and fay, and w, which
// names in its log whom it likes. db-1 holds both; vorg and worg are the
// genesis ids of their logs.
type outOrg struct {
	*passOrg
	v, w       *testOrg
	vorg, worg string
	eve, fay   passMan
}

func newOutOrg(t testing.TB) *outOrg { t.Helper(); return newOutOrgOf(t, false) }

// joint: both recovery keys together replace the vendor's root.
func newOutOrgOf(t testing.TB, joint bool) *outOrg {
	t.Helper()
	x := &outOrg{passOrg: newPassOrg(t), v: newTestOrg(t, t0), w: newTestOrg(t, t0)}
	x.v.joint = joint
	x.outside = true
	x.take(t, 2, x.at, "person:ana@acme.com")
	x.eve, x.fay = x.v.passMan(t, "eve-1", "eve@vendor.example"), x.v.passMan(t, "fay-1", "fay@vendor.example")
	x.vorg, x.worg = x.v.ml.log.Org(), x.w.memberLog(t).log.Org()
	x.o.ver.UsePartners(MemoryPartners())
	x.hold(t, x.v, x.at)
	x.hold(t, x.w, x.at)
	return x
}

// hold is db-1 taking what o's machines say of o at at, as from a client's
// head exchange.
func (x *outOrg) hold(t testing.TB, o *testOrg, at time.Time) {
	t.Helper()
	org := o.memberLog(t).log.Org()
	x.o.ver.mu.Lock()
	x.o.ver.want(org, at.Add(time.Hour))
	x.o.ver.mu.Unlock()
	check(t, x.show(t, o, at))
}

func (x *outOrg) show(t testing.TB, o *testOrg, at time.Time) error {
	t.Helper()
	return x.o.ver.TakeVendor(o.ml.log.Org(), orggossip.Gossip{Org: o.ml.log.Org(), Checkpoint: o.ml.checkpointAt(at)},
		orggossip.VendorProof{Root: o.root.Raw, Recovery: o.rec.Raw, Issuer: o.iss.Raw, CRL: o.crl(t, at), Entries: o.ml.lines()}, at)
}

// also is m's key as o's member name too: one key two organisations name.
func (m passMan) also(t testing.TB, o *testOrg, name, email string) passMan {
	t.Helper()
	tmpl := leafTemplate(t, o.orgID, name, []string{"ci"}, t0)
	tmpl.EmailAddresses = []string{email}
	m.cert, m.who = o.logged(t, mint(t, tmpl, o.iss, m.cert.PublicKey, o.issKey)), KindPerson+":"+email
	return m
}

// to is a step to m as organisation vorg's.
func (x *outOrg) to(id int, m passMan, vorg string, more int) passStep {
	s := x.step(id, m, more)
	s.VOrg = vorg
	return s
}

// enter is db-1's answer to m, a machine of o, on the pass raw at at.
func (x *outOrg) enter(t testing.TB, m passMan, o *testOrg, raw []byte, at time.Time) (time.Time, string, error) {
	t.Helper()
	return admitClient(x.o.ver, x.rules, []*x509.Certificate{m.cert, o.iss, x.carrier(t, m, raw)}, x.self, []string{"pg"}, at)
}

// Ana passes db-1/pg to the vendor's eve, eve to her colleague fay; ana to
// ben, ben to eve. Each is let in by the chain, until its smallest limit,
// and the audit names the organisation beside the name it gave.
func TestPassLetsAnOutsiderIn(t *testing.T) {
	t.Parallel()
	x := newOutOrg(t)
	toEve := passLink{x.ana, x.to(1, x.eve, x.vorg, 1)}
	toFay := passLink{x.eve, x.to(2, x.fay, x.vorg, 0)}
	toFay.step.Until = x.at.Add(10 * time.Minute).UTC()
	const one = "pass p-0000000000000001 by person:ana@acme.com for "
	for _, c := range []struct {
		who   passMan
		links []passLink
		until time.Duration
		by    string
	}{
		{x.eve, []passLink{toEve}, 30 * time.Minute, one + "person:eve@vendor.example of " + x.v.orgID},
		{x.fay, []passLink{toEve, toFay}, 10 * time.Minute, one + "person:eve@vendor.example of " + x.v.orgID + ", pass p-0000000000000002 by person:eve@vendor.example of " + x.v.orgID + " for person:fay@vendor.example of " + x.v.orgID},
		{x.eve, []passLink{{x.ana, x.step(1, x.ben, 1)}, {x.ben, x.to(2, x.eve, x.vorg, 0)}}, 30 * time.Minute, one + "person:ben@acme.com, pass p-0000000000000002 by person:ben@acme.com for person:eve@vendor.example of " + x.v.orgID},
	} {
		until, by, err := x.enter(t, c.who, x.v, chain(t, c.links...), x.at)
		if err != nil || !until.Equal(x.at.Add(c.until)) || by != c.by {
			t.Errorf("%s on %d steps: until %s (want %s), by %q (want %q): %v", c.who.who, len(c.links), until, x.at.Add(c.until), by, c.by, err)
		}
	}
	if _, err := AdmitClient(x.o.ver, x.rules, []*x509.Certificate{x.eve.cert, x.v.iss}, x.self, []string{"pg"}, x.at); err == nil {
		t.Error("eve is let in with no pass")
	}
}

// Leave to pass on to colleagues is not leave for outsiders, and what let
// them in ends once the rule says so no more (PassVendor.tla
// outside-by-colleagues-rule, outside-switch-ignored).
func TestPassToAnOutsiderNeedsTheRulesWord(t *testing.T) {
	t.Parallel()
	x := newOutOrg(t)
	raw := chain(t, passLink{x.ana, x.to(1, x.eve, x.vorg, 0)})
	if _, _, err := x.enter(t, x.eve, x.v, raw, x.at); err != nil {
		t.Fatal(err)
	}
	x.outside = false
	x.take(t, 3, x.at.Add(time.Second), "person:ana@acme.com")
	if _, _, err := x.enter(t, x.eve, x.v, raw, x.at); !errors.Is(err, errPassInside) {
		t.Errorf("under a rule for colleagues: %v", err)
	}
	if _, _, err := x.open(t, x.ben, chain(t, passLink{x.ana, x.step(1, x.ben, 0)}), x.at); err != nil {
		t.Errorf("a colleague under it: %v", err)
	}
	x.allow = 0
	x.take(t, 4, x.at.Add(2*time.Second), "person:ana@acme.com")
	if _, _, err := x.enter(t, x.eve, x.v, raw, x.at); !errors.Is(err, errPassOff) {
		t.Errorf("under a rule for ana alone: %v", err)
	}
	if err := (Policy{OrgID: "o", Number: 1, Rules: []Rule{{Who: "person:a@b", Where: "machine:m", Service: "s", Outside: true}}}).Valid(); err == nil {
		t.Error("a rule that lets nobody pass on lets outsiders in")
	}
}

// Whose a key is, is what the step says and that organisation's own log
// confirms, never another organisation db-1 holds as well (PassVendor.tla
// OrgHeld, StaysOut, RemovedStays).
func TestPassClaimsAnotherOrganisation(t *testing.T) {
	t.Parallel()
	x := newOutOrg(t)
	eveAtW, wanda := x.eve.also(t, x.w, "eve-1", "eve@vendor.example"), x.w.passMan(t, "wanda-1", "wanda@w.example")
	fayAtW := x.fay.also(t, x.w, "fay-1", "fay@vendor.example")
	benAtV := x.ben.also(t, x.v, "ben-9", "ben@vendor.example") // acme's ben, whom the vendor names too
	x.hold(t, x.w, x.at.Add(time.Second))
	x.hold(t, x.v, x.at.Add(time.Second))
	toEve := passLink{x.ana, x.to(1, x.eve, x.vorg, 1)}
	for name, c := range map[string]struct {
		who   passMan
		at    *testOrg
		links []passLink
		want  error
	}{
		"org-unchecked: the vendor's step, another's certificate": {eveAtW, x.w, []passLink{toEve}, orggossip.ErrVendorUnheld},
		"a key of w that the step calls the vendor's":             {wanda, x.w, []passLink{{x.ana, x.to(1, wanda, x.vorg, 0)}}, orggossip.ErrVendorUnheld},
		"signer-org-unchecked: eve signed under w's certificate":  {x.fay, x.v, []passLink{toEve, {eveAtW, x.to(2, x.fay, x.vorg, 0)}}, orggossip.ErrVendorUnheld},
		"leaves-again: to a third organisation":                   {fayAtW, x.w, []passLink{toEve, {x.eve, x.to(2, fayAtW, x.worg, 0)}}, errPassAway},
		"leaves-again: back":                                      {x.ben, x.o, []passLink{toEve, {x.eve, x.step(2, x.ben, 0)}}, errPassAway},
		"own-key-as-outsider: acme's own":                         {benAtV, x.v, []passLink{{x.ana, x.to(1, benAtV, x.vorg, 0)}}, errPassOwnKey},
		"another person than the vendor's log names":              {x.eve, x.v, []passLink{{x.ana, func() passStep { s := x.to(1, x.eve, x.vorg, 0); s.Who = "person:ceo@vendor.example"; return s }()}}, errPassMember},
		"no organisation db-1 holds":                              {x.eve, x.v, []passLink{{x.ana, x.to(1, x.eve, strings.Repeat("a", 64), 0)}}, orggossip.ErrVendorUnheld},
		"acme itself":                                             {x.eve, x.v, []passLink{{x.ana, x.to(1, x.eve, x.o.ml.log.Org(), 0)}}, errPassOwnKey},
		"stranger-starts: eve signs for herself":                  {x.eve, x.v, []passLink{{x.eve, x.to(1, x.eve, x.vorg, 0)}}, errPassMember},
		"any-holder: fay on eve's":                                {x.fay, x.v, []passLink{toEve}, errPassHolder},
		"a name that hides what follows it":                       {x.eve, x.v, []passLink{{x.ana, func() passStep { s := x.to(1, x.eve, x.vorg, 0); s.Who = "person:eve\x1b[2K@vendor.example"; return s }()}}, errPassForm},
		"more steps than eve was given":                           {x.fay, x.v, []passLink{{x.ana, x.to(1, x.eve, x.vorg, 0)}, {x.eve, x.to(2, x.fay, x.vorg, 0)}}, errPassSteps},
	} {
		if _, _, err := x.enter(t, c.who, c.at, chain(t, c.links...), x.at); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	x.o.ml.remove(x.ben.cert) // removed at acme, and named by the vendor: still not let in
	_, err := x.o.ml.take(x.o.ver)
	check(t, err)
	if _, _, err := x.enter(t, benAtV, x.v, chain(t, passLink{x.ana, x.to(1, benAtV, x.vorg, 0)}), x.at); !errors.Is(err, errPassOwnKey) {
		t.Errorf("one acme removed, as the vendor's: %v", err)
	}
}

// The vendor removes eve, by its log or its issuer's list: neither she nor
// fay, whom she passed the access to, is let in any more (PassVendor.tla
// LossEnds; holder-loss-ignored, engineer-loss-ignored).
func TestPassEndsWithTheVendorsRemoval(t *testing.T) {
	t.Parallel()
	for how, remove := range map[string]func(x *outOrg){
		"the log":  func(x *outOrg) { x.v.ml.remove(x.eve.cert) },
		"the list": func(x *outOrg) { x.v.revoked = append(x.v.revoked, x.eve.cert.SerialNumber) },
	} {
		x := newOutOrg(t)
		toEve := passLink{x.ana, x.to(1, x.eve, x.vorg, 1)}
		eves, fays := chain(t, toEve), chain(t, toEve, passLink{x.eve, x.to(2, x.fay, x.vorg, 0)})
		open := func() (eve, fay error) {
			_, _, eve = x.enter(t, x.eve, x.v, eves, x.at)
			_, _, fay = x.enter(t, x.fay, x.v, fays, x.at)
			return eve, fay
		}
		if eve, fay := open(); eve != nil || fay != nil {
			t.Fatalf("before: %v, %v", eve, fay)
		}
		remove(x)
		x.hold(t, x.v, x.at)
		if eve, fay := open(); eve == nil || fay == nil {
			t.Errorf("by %s, once the vendor removed eve: eve %v, fay %v", how, eve, fay)
		}
	}
}

// The vendor replaces its root: what stands on a certificate of before ends;
// eve, renewed, is let in on the pass she had, and fay needs a new one of
// hers (PassVendor.tla RootEnds; root-ignored, middle-root-ignored).
func TestPassAndTheVendorsNewRoot(t *testing.T) {
	t.Parallel()
	for name, joint := range map[string]bool{"by one recovery key": false, "by both": true} {
		t.Run(name, func(t *testing.T) { t.Parallel(); newRootEnds(t, joint) })
	}
}

func newRootEnds(t *testing.T, joint bool) {
	x := newOutOrgOf(t, joint)
	toEve := passLink{x.ana, x.to(1, x.eve, x.vorg, 1)}
	eves, fays := chain(t, toEve), chain(t, toEve, passLink{x.eve, x.to(2, x.fay, x.vorg, 0)})
	was := *x.v
	x.v.rotate(t, t0.Add(time.Second))
	x.hold(t, x.v, x.at)
	if _, _, err := x.enter(t, x.eve, &was, eves, x.at); err == nil {
		t.Error("eve under the old root is let in")
	}
	eve, fay := x.eve, x.fay
	eve.cert, fay.cert = x.v.reissue(t, eve.cert), x.v.reissue(t, fay.cert)
	if _, by, err := x.enter(t, eve, x.v, eves, x.at); err != nil || !strings.HasSuffix(by, x.v.orgID) {
		t.Errorf("eve, renewed under the new root: %q, %v", by, err)
	}
	if _, _, err := x.enter(t, fay, x.v, fays, x.at); err == nil {
		t.Error("fay on a step eve signed under the old root is let in")
	}
	if _, _, err := x.enter(t, fay, x.v, chain(t, toEve, passLink{eve, x.to(3, x.fay, x.vorg, 0)}), x.at); err != nil {
		t.Errorf("fay on a step eve signed under the new root: %v", err)
	}
}

// The step eve signed ends with the certificate she signed it under, and
// nobody is let in on a word of the vendor's that has lapsed (PassVendor.tla
// SignerEnds, BlindEnds; middle-certificate-ignored, vendor-no-lapse).
func TestPassEndsWithTheSignersCertificateAndTheVendorsWord(t *testing.T) {
	t.Parallel()
	x := newOutOrg(t)
	tmpl := leafTemplate(t, x.v.orgID, "eve-1", []string{"ci"}, t0)
	tmpl.EmailAddresses, tmpl.NotAfter = x.eve.cert.EmailAddresses, x.at.Add(5*time.Minute)
	short := x.eve
	short.cert = mint(t, tmpl, x.v.iss, x.eve.cert.PublicKey, x.v.issKey)
	fays := chain(t, passLink{x.ana, x.to(1, x.eve, x.vorg, 1)}, passLink{short, x.to(2, x.fay, x.vorg, 0)})
	until, _, err := x.enter(t, x.fay, x.v, fays, x.at)
	if err != nil || !until.Equal(tmpl.NotAfter) {
		t.Fatalf("fay until %s, want eve's certificate's end %s: %v", until, tmpl.NotAfter, err)
	}
	if _, _, err := x.enter(t, x.fay, x.v, fays, tmpl.NotAfter); !errors.Is(err, errPassEnded) {
		t.Errorf("once eve's certificate ended: %v", err)
	}
	long := x.to(1, x.eve, x.vorg, 0)
	long.Until = x.at.Add(48 * time.Hour).UTC()
	eves := chain(t, passLink{x.ana, long})
	vd := x.o.ver.vendors[x.vorg]
	next, _, cp := vd.heldFor(x.eve.cert, x.v.iss)
	lapse := time.Unix(min(next, cp), 0)
	if until, _, err := x.enter(t, x.eve, x.v, eves, x.at); err != nil || until.After(lapse) {
		t.Fatalf("eve until %s, past the vendor's word, %s: %v", until, lapse, err)
	}
	x.o.takeCRL(t, lapse.Add(-time.Second))
	x.take(t, 3, lapse.Add(-time.Second), "person:ana@acme.com")
	if _, _, err := x.enter(t, x.eve, x.v, eves, lapse); !errors.Is(err, orggossip.ErrVendorUnheld) {
		t.Errorf("once the vendor's word lapsed: %v", err)
	}
}

// Who may end a step out of the organisation, by the list acme's issuer
// signs: ana, an admin, and eve for fay; not fay, nor another vendor's
// (PassVendor.tla RevokedEnds, OnlyWithSay).
func TestPassRevokesOfAnOutsidersStep(t *testing.T) {
	t.Parallel()
	const s1, s2 = "p-0000000000000001", "p-0000000000000002"
	for name, c := range map[string]struct {
		id       string
		by       func(x *outOrg) string
		eve, fay bool // let in still
	}{
		"giver-revoke-of-last-only": {s1, func(x *outOrg) string { return x.ana.id }, false, false},
		"ana ends fay's":            {s2, func(x *outOrg) string { return x.ana.id }, true, false},
		"engineer-revoke-ignored":   {s2, func(x *outOrg) string { return x.eve.id }, true, false},
		"admin-revoke-ignored":      {s1, func(*outOrg) string { return "" }, false, false},
		"anyone-revokes: eve ana's": {s1, func(x *outOrg) string { return x.eve.id }, true, true},
		"anyone-revokes: fay eve's": {s2, func(x *outOrg) string { return x.fay.id }, true, true},
	} {
		x := newOutOrg(t)
		toEve := passLink{x.ana, x.to(1, x.eve, x.vorg, 1)}
		x.o.revoked = append(x.o.revoked, PassSerial(x.o.orgID, c.id, c.by(x)))
		x.o.takeCRL(t, x.at)
		_, _, eve := x.enter(t, x.eve, x.v, chain(t, toEve), x.at)
		_, _, fay := x.enter(t, x.fay, x.v, chain(t, toEve, passLink{x.eve, x.to(2, x.fay, x.vorg, 0)}), x.at)
		if (eve == nil) != c.eve || (fay == nil) != c.fay || eve != nil && !errors.Is(eve, errPassRevoked) || fay != nil && !errors.Is(fay, errPassRevoked) {
			t.Errorf("%s: eve %v, fay %v", name, eve, fay)
		}
	}
}

// db-1 takes an organisation up only for a chain whose giver it checked: a
// stranger's, or one under a rule for colleagues, leaves nothing behind
// (PassVendor.tla NothingLeft, takes-up-any).
func TestPassOfAStrangerBringsNoOrganisation(t *testing.T) {
	t.Parallel()
	x := newOutOrg(t)
	forget := func() {
		x.o.ver.vendors, x.o.ver.wanted = nil, nil
		x.o.ver.UsePartners(MemoryPartners())
	}
	forget()
	good := chain(t, passLink{x.ana, x.to(1, x.eve, x.vorg, 0)})
	for name, raw := range map[string][]byte{
		"eve's own":           chain(t, passLink{x.eve, x.to(1, x.eve, x.vorg, 0)}),
		"ben's, with no rule": chain(t, passLink{x.ben, x.to(1, x.eve, x.vorg, 0)}),
	} {
		if _, _, err := x.enter(t, x.eve, x.v, raw, x.at); err == nil || errors.Is(err, orggossip.ErrVendorUnheld) {
			t.Errorf("%s: %v", name, err)
		}
		if err := x.show(t, x.v, x.at); err == nil || len(x.o.ver.vendors) != 0 {
			t.Errorf("%s brought the vendor: %v", name, err)
		}
	}
	if _, _, err := x.enter(t, x.eve, x.v, good, x.at); !errors.Is(err, orggossip.ErrVendorUnheld) {
		t.Fatalf("ana's, the vendor not held: %v", err)
	}
	if err := x.show(t, x.v, x.at); err != nil {
		t.Fatalf("the vendor ana's step names: %v", err)
	}
	x.o.ver.wanted = nil // a machine started again holds the vendor and has let nobody in yet
	if _, _, err := x.enter(t, x.eve, x.v, good, x.at); err != nil {
		t.Fatalf("eve, the vendor taken: %v", err)
	}
	if held := x.o.ver.HeldVendors(x.at); !slices.Contains([]string{x.v.orgID}, held[x.vorg]) || len(held) != 1 {
		t.Errorf("the lists followed: %v", held)
	}
}

// A service with fresh: takes a pass by the list that admitted it: that of the
// member who passed the access to the vendor, or to a command.
func TestAPassIsAsFreshAsTheGiversList(t *testing.T) {
	t.Parallel()
	x := newOutOrg(t)
	cmd, key := selfSigned(t, nil)
	run := x.ana
	run.cert, run.key = cmd, key
	run.id, _ = orglog.KeyID(cmd.PublicKey)
	toCmd := x.step(1, run, 0)
	toCmd.Who = "key:claude"
	for name, certs := range map[string][]*x509.Certificate{
		"the vendor's engineer": {x.eve.cert, x.v.iss, x.carrier(t, x.eve, chain(t, passLink{x.ana, x.to(1, x.eve, x.vorg, 0)}))},
		"a command":             {cmd, passCarrierOf(t, x.o.orgID, toCmd.ID, cmd, key, chain(t, passLink{x.ana, toCmd}))},
	} {
		until, err := AdmitClient(x.o.ver, x.rules, certs, x.self, []string{"pg"}, x.at)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		this := x.o.ver.crls[KeyFingerprint(x.o.iss.PublicKey)].this
		fresh := x.at.Sub(this) + time.Minute
		if got, err := x.o.ver.FreshBound(certs, fresh, until, x.at); err != nil || !got.Equal(minTime(until, this.Add(fresh))) {
			t.Errorf("%s: until %s: %v", name, got, err)
		}
		if _, err := x.o.ver.FreshBound(certs, fresh, until, this.Add(fresh)); err == nil {
			t.Errorf("%s is admitted past the bound", name)
		}
	}
}

// Whose machine a caller is, for the service that is told: a vendor's
// certificate may hold the very names of a member's.
func TestAVendorsCallerIsMarked(t *testing.T) {
	t.Parallel()
	x := newOutOrg(t)
	out := x.carrier(t, x.eve, chain(t, passLink{x.ana, x.to(1, x.eve, x.vorg, 0)}))
	in := x.carrier(t, x.ben, chain(t, passLink{x.ana, x.step(1, x.ben, 0)}))
	bad := *out
	bad.URIs = []*url.URL{{Scheme: "nfltr", Host: Domain(x.o.orgID), Path: passURIPath + "p-1", RawQuery: "chain=!"}}
	for name, c := range map[string]struct {
		certs []*x509.Certificate
		want  bool
	}{
		"nobody":                         {nil, false},
		"a member":                       {[]*x509.Certificate{x.ana.cert, x.o.iss}, false},
		"a member on a pass":             {[]*x509.Certificate{x.ben.cert, x.o.iss, in}, false},
		"a vendor's engineer on a pass":  {[]*x509.Certificate{x.eve.cert, x.v.iss, out}, true},
		"a vendor's engineer on a grant": {[]*x509.Certificate{x.eve.cert, x.v.iss, x.eve.cert, x.o.iss}, true},
		"a pass that cannot be read":     {[]*x509.Certificate{x.eve.cert, x.v.iss, &bad}, true},
	} {
		if got := OutsideCaller(c.certs); got != c.want {
			t.Errorf("%s: another organisation's %v, want %v", name, got, c.want)
		}
	}
}

// A step names one machine and one service by names that a command takes: they
// are shown to other people inside commands (tryIt).
func TestAStepsPlaceIsOneACommandTakes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		where, service string
		ok             bool
	}{
		{"machine:db-1", "pg", true},
		{"machine:0db", "pg-2", true},
		{"machine:db-1", "pg\x1b[2K", false},
		{"machine:db-1", "pg\n", false},
		{"machine:db-1", "$(curl${IFS}x|sh)", false},
		{"machine:db-1", "Pg", false},
		{"machine:db-1", "5432", false},
		{"machine:db-1", "*", false},
		{"machine:db-1", "", false},
		{"machine:db_1", "pg", false},
		{"machine:db-1;reboot", "pg", false},
		{"machine:-db", "pg", false},
		{"machine:", "pg", false},
		{"group:ci", "pg", false},
		{"machine:" + strings.Repeat("d", 64), "pg", false},
	} {
		for _, out := range []bool{true, false} {
			x := newOutOrg(t)
			s := x.step(1, x.ben, 0)
			if out {
				s = x.to(1, x.eve, x.vorg, 0)
			}
			s.Where, s.Service = c.where, c.service
			if _, err := readPass(chain(t, passLink{x.ana, s}), x.o.orgID); (err == nil) != c.ok {
				t.Errorf("%q/%q, out of the organisation %v: %v", c.where, c.service, out, err)
			}
		}
	}
}

// An issuer takes the end of no step past what the one above it allows: such a
// chain opens nothing (StandsOn).
func TestARevokeStandsOnStepsThatWereAllowed(t *testing.T) {
	t.Parallel()
	x := newOutOrg(t)
	toEve := func(more int) passLink { return passLink{x.ana, x.to(1, x.eve, x.vorg, more)} }
	toFay := passLink{x.eve, x.to(2, x.fay, x.vorg, 1)}
	back := passLink{x.fay, x.to(3, x.eve, x.vorg, 0)}
	for name, c := range map[string]struct {
		more int
		id   string
		by   string
		tail []passLink
		ok   bool
	}{
		"one step, allowed":         {1, "p-0000000000000002", x.eve.id, []passLink{toFay}, true},
		"one step, none allowed":    {0, "p-0000000000000002", x.eve.id, []passLink{toFay}, false},
		"two steps, allowed":        {2, "p-0000000000000003", x.fay.id, []passLink{toFay, back}, true},
		"two steps, one allowed":    {1, "p-0000000000000003", x.fay.id, []passLink{toFay, back}, false},
		"the first of two too many": {1, "p-0000000000000002", x.eve.id, []passLink{toFay, back}, false},
	} {
		listed := chain(t, toEve(c.more))
		if _, ok := StandsOn(chain(t, append([]passLink{toEve(c.more)}, c.tail...)...), listed, x.o.orgID, c.id, c.by); ok != c.ok {
			t.Errorf("%s: %v", name, ok)
		}
	}
}
