// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orggossip"
	"github.com/nfltr/nfltr/relay/client/orghosted"
)

// vendorRig is passRig and a vendor, whose eve-1 and fay-1 hold the
// customer's root and list, as TrustOrg gives them.
type vendorRig struct {
	*passRig
	v        *testOrg
	eve, fay *Identity
	seen     map[*Identity]*Verifier // the customer, as each of them holds it
}

func newVendorRig(t testing.TB, rule Rule) *vendorRig {
	t.Helper()
	r := &vendorRig{passRig: newPassRig(t, 1), seen: map[*Identity]*Verifier{}}
	r.allow(t, rule)
	r.v = newTestOrg(t, r.now)
	r.v.tokenPerson = ownerPerson(r.v.orgID)
	d := t.TempDir()
	for _, n := range []string{"eve-1", "fay-1"} {
		r.v.enrolDir(t, filepath.Join(d, n), n, r.now, "ci")
	}
	r.eve, r.fay = load(t, filepath.Join(d, "eve-1")), load(t, filepath.Join(d, "fay-1"))
	for _, m := range []*Identity{r.eve, r.fay} {
		ver, err := NewVerifier(r.o.root, r.o.rec, Fingerprint(r.o.root), Fingerprint(r.o.rec))
		check(t, err)
		ver.Foreign()
		check(t, ver.TakeCRL(r.o.crl(t, r.now), r.o.iss, r.now))
		check(t, m.TakeCrossOrg(r.o.orgID, ver, nil, nil))
		r.seen[m] = ver
	}
	return r
}

func outsideRule(steps int) Rule {
	return Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "pg", Pass: steps, Outside: true}
}

// out has ana give m, of the vendor, db-1/pg; told is what her issuer was sent.
func (r *vendorRig) out(t testing.TB, from *Identity, m *Identity, a PassAsk) (line string, p Pass, told SignedAct) {
	t.Helper()
	k, err := m.OutsideKey()
	check(t, err)
	a.Service, a.Machine = "pg", "db-1"
	line, p, told, err = from.GiveOutside(a, k, r.now)
	check(t, err)
	return line, p, told
}

// enter is db-1's answer to m's session on what m presents, with the head
// exchange when it asks for one.
func (r *vendorRig) enter(t testing.TB, m *Identity) (string, error) {
	t.Helper()
	cert, _ := m.CrossPassCertificate(r.o.orgID, "pg", "db-1")
	if cert == nil {
		return "", errors.New("it presents no pass")
	}
	var certs []*x509.Certificate
	for _, der := range cert.Certificate {
		c, err := x509.ParseCertificate(der)
		check(t, err)
		certs = append(certs, c)
	}
	_, err := r.db.CheckClient(certs, []string{"pg"}, r.now)
	if errors.Is(err, orggossip.ErrVendorUnheld) {
		check(t, r.db.ver.TakeVendor(m.ver.logOrg(), orggossip.Gossip{Org: m.ver.logOrg(), Checkpoint: r.v.ml.checkpointAt(r.now)}, m.VendorProof(), r.now))
		_, err = r.db.CheckClient(certs, []string{"pg"}, r.now)
	}
	if err != nil {
		return "", err
	}
	return AdmittedBy(r.db.ver, &r.db.rules, certs, Checked{Name: "db-1", Groups: []string{"ci"}}, []string{"pg"}, r.now), nil
}

// The design's vendor example: eve sends her key, ana gives her db-1/pg to
// pass on once, eve hands it to fay. Both are let in, and nothing of it needs
// a grant; ana's issuer is told of hers, and of eve's end of fay's.
func TestAPassGoesToAVendorAndOn(t *testing.T) {
	t.Parallel()
	r := newVendorRig(t, outsideRule(2))
	line, p, told := r.out(t, r.ana, r.eve, PassAsk{For: 4 * time.Hour, More: 1})
	if p.VOrg != r.eve.ver.logOrg() || p.Org != "" || p.For != "eve-1" || p.More != 1 {
		t.Fatalf("given: %+v", p)
	}
	var a GrantAct
	check(t, json.Unmarshal(told.Body, &a))
	if o, err := ReadOutsidePass(told.Req, r.o.orgID); a.Act != "pass" || a.ID != p.ID || err != nil || o.ID != p.ID || o.VOrg != a.VOrg || a.VOrg != p.VOrg {
		t.Fatalf("the issuer was told %+v: %v", a, err)
	}
	got := r.take(t, r.eve, line)
	if got.Org != r.o.orgID || !got.ByOutside || got.By != "ana-1" || got.Target() != "db-1/pg" {
		t.Fatalf("taken: %+v", got)
	}
	if h := r.eve.CrossHeld(r.now); len(h) != 1 || h[0].Org != r.o.orgID || h[0].Where != "db-1" || h[0].Service != "pg" || !h[0].Until.Equal(p.Until) {
		t.Fatalf("eve may open %+v", h)
	}
	if by, err := r.enter(t, r.eve); err != nil || by != "pass "+p.ID+" by machine:ana-1 for machine:eve-1 of "+r.v.orgID {
		t.Fatalf("eve: %q %v", by, err)
	}
	on, p2, err := r.eve.GivePass(PassAsk{Service: "pg", Machine: "db-1", To: "fay-1", Org: r.o.orgID}, r.now)
	check(t, err)
	if p2.By != "eve-1" || p2.For != "fay-1" || p2.Org != r.o.orgID || p2.Until.After(r.eve.cert.Leaf.NotAfter) {
		t.Fatalf("eve gave %+v", p2)
	}
	if got := r.take(t, r.fay, on); got.By != "eve-1" || got.ByOutside {
		t.Errorf("fay took %+v", got)
	}
	if by, err := r.enter(t, r.fay); err != nil || !strings.HasSuffix(by, "pass "+p2.ID+" by machine:eve-1 of "+r.v.orgID+" for machine:fay-1 of "+r.v.orgID) {
		t.Fatalf("fay: %q %v", by, err)
	}

	got, act, err := r.eve.RevokePass(t.Context(), p2.ID[:8], r.now, func(context.Context, RevokeMessage) error {
		t.Error("eve's revoke went to a mailbox db-1 does not read")
		return nil
	})
	check(t, err)
	check(t, json.Unmarshal(act.Body, &a))
	key, _ := r.eve.OutsideKey()
	if end, ok := StandsOn(act.Req, told.Req, r.o.orgID, a.ID, key.Key); got.ID != p2.ID || !ok || end.IsZero() || a.OrgID != r.o.orgID || a.VOrg != key.VOrg {
		t.Fatalf("eve's revoke: %+v, stands on ana's %v", a, ok)
	}
	r.o.revoked = append(r.o.revoked, PassSerial(r.o.orgID, p2.ID, key.Key)) // as ana's issuer lists it
	crl := r.o.crl(t, r.now)
	check(t, r.db.ver.TakeCRL(crl, r.o.iss, r.now))
	if _, err := r.enter(t, r.fay); !errors.Is(err, errPassRevoked) {
		t.Errorf("fay, ended: %v", err)
	}
	if _, err := r.enter(t, r.eve); err != nil {
		t.Errorf("eve, whose own goes on: %v", err)
	}
	check(t, r.seen[r.fay].TakeCRL(crl, r.o.iss, r.now))
	if w := r.fay.CrossPassWord(r.o.orgID, p2.ID, "pg", "db-1", r.now); !strings.Contains(w, "eve-1's pass for db-1/pg was ended") {
		t.Errorf("fay reads %q", w)
	}
	check(t, r.eve.ForgetGiven(p2.ID, r.now))
	if given, err := r.eve.GivenPasses(r.now); err != nil || len(given) != 0 {
		t.Errorf("eve still lists %v, %v", given, err)
	}
}

// ana keeps the pass before her issuer hears of it: whatever becomes of the
// telling, she can end it, and an issuer's no takes it off again.
func TestAPassToAVendorIsKeptBeforeItIsTold(t *testing.T) {
	t.Parallel()
	r := newVendorRig(t, outsideRule(1))
	line, p, told := r.out(t, r.ana, r.eve, PassAsk{})
	m := load(t, r.ana.dir) // another process of hers
	got, act, err := m.RevokePass(t.Context(), p.ID, r.now, func(context.Context, RevokeMessage) error { return nil })
	check(t, err)
	if o, err := ReadOutsidePass(told.Req, r.o.orgID); err != nil || o.ID != p.ID || got.ID != p.ID || act == nil {
		t.Fatalf("told of %+v, ended %+v: %v", o, got, err)
	}
	_, p, _ = r.out(t, r.ana, r.fay, PassAsk{})
	check(t, r.ana.ForgetGiven(p.ID, r.now))
	if given, err := r.ana.GivenPasses(r.now); err != nil || len(given) != 1 || given[0].ID != got.ID {
		t.Errorf("after the issuer's no to fay's, ana keeps %+v: %v", given, err)
	}
	r.take(t, r.eve, line)
	if _, err := r.enter(t, r.eve); err != nil {
		t.Fatal(err) // db-1 has not read the revoke
	}
}

// What a person is told who passes access out of the organisation, or on
// within another, and may not: each says what to do next.
func TestPassesAcrossOrganisationsSayWhatToDo(t *testing.T) {
	t.Parallel()
	r := newVendorRig(t, outsideRule(2))
	eve, err := r.eve.OutsideKey()
	check(t, err)
	give := func(m *Identity, a PassAsk, k OutsideKey) error {
		a.Service, a.Machine = "pg", "db-1"
		_, _, _, err := m.GiveOutside(a, k, r.now)
		return err
	}
	on := func(m *Identity, a PassAsk) error {
		a.Service, a.Machine, a.Org = "pg", "db-1", r.o.orgID
		_, _, err := m.GivePass(a, r.now)
		return err
	}
	own, err := r.ben.OutsideKey()
	check(t, err)
	was := eve
	was.Key = own.Key // ben's own key, sent as the vendor's
	line, _, _ := r.out(t, r.ana, r.eve, PassAsk{})
	r.take(t, r.eve, line)
	bens, _ := r.give(t, r.ana, r.ben, PassAsk{More: 1})
	r.take(t, r.ben, bens)
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"her own organisation's key": {give(r.ana, PassAsk{}, own), "of your own organisation: name the machine"},
		"a key that was a member's":  {give(r.ana, PassAsk{}, was), "was a machine's of your own organisation"},
		"cem, with nothing":          {give(r.cem, PassAsk{}, eve), "nfltr access request db-1/pg"},
		"too often":                  {give(r.ana, PassAsk{More: 2}, eve), "--more 1"},
		"past a week":                {give(r.ana, PassAsk{For: 8 * 24 * time.Hour}, eve), "the latest you can give"},
		"eve, whose goes no further": {on(r.eve, PassAsk{To: "fay-1"}), `Ask "ana-1" of organisation ` + r.o.orgID + " for a pass with --more 1"},
		"eve, to a stranger":         {on(r.eve, PassAsk{To: "ana-1"}), "goes to your colleagues only"},
		"fay, with nothing":          {on(r.fay, PassAsk{To: "eve-1"}), "holds no pass for db-1/pg of organisation " + r.o.orgID},
		"only tried":                 {r.ana.TryOutside(PassAsk{Service: "pg", Machine: "db-1", More: 2}, eve, r.now), "--more 1"},
		"a command on another's": {func() error {
			_, _, err := r.eve.RunPass(PassAsk{Service: "pg", Machine: "db-1", Org: r.o.orgID}, "psql", r.now)
			return err
		}(), "nfltr forward db-1/pg"},
		"another machine takes it":  {func() error { _, _, err := r.fay.TakePass(line, r.now); return err }(), "works on eve-1 only"},
		"the giver's side takes it": {func() error { _, _, err := r.ben.TakePass(line, r.now); return err }(), "this is ben-1"},
	} {
		if c.err == nil || !strings.Contains(c.err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, c.err, c.want)
		}
	}
	check(t, r.ana.TryOutside(PassAsk{Service: "pg", Machine: "db-1"}, eve, r.now))
	if given, err := r.ana.GivenPasses(r.now); err != nil || len(given) != 2 { // eve's and ben's
		t.Errorf("ana keeps %d passes, one she only tried among them: %v", len(given), err)
	}
	if err := give(r.ben, PassAsk{}, eve); err != nil {
		t.Errorf("ben, on a pass whose rule lets outsiders in: %v", err)
	}
	r.allow(t, Rule{Who: "machine:ana-1", Where: "machine:db-1", Service: "pg", Pass: 2})
	for name, m := range map[string]*Identity{"ana": r.ana, "ben": r.ben} {
		if err := give(m, PassAsk{}, eve); err == nil || !strings.Contains(err.Error(), "--outside") {
			t.Errorf("%s, by a rule for colleagues: %v", name, err)
		}
	}
}

// The key line says whom it names, survives a mail program, and has one form
// and one code: every change of it is refused or changes the code.
func TestTheKeyLine(t *testing.T) {
	t.Parallel()
	r := newVendorRig(t, outsideRule(1))
	k, err := r.eve.OutsideKey()
	check(t, err)
	line := k.Line()
	got, err := ReadKeyLine(" " + line[:60] + "\r\n  " + line[60:] + "\n")
	if err != nil || got != k || got.Code() != k.Code() || got.Name() != "eve-1" {
		t.Fatalf("%+v, %v", got, err)
	}
	if id, name := got.Org(); id != r.v.orgID || name != "acme" {
		t.Errorf("the organisation %q %q", id, name)
	}
	if c := k.Code(); len(c) != 19 || strings.Count(c, "-") != 3 {
		t.Errorf("the code %q", c)
	}
	fay, err := r.fay.OutsideKey()
	check(t, err)
	acme, err := r.ana.OutsideKey()
	check(t, err)
	for name, x := range map[string]OutsideKey{
		"another key":          {k.Who, fay.Key, k.VOrg, k.Genesis},
		"another name":         {fay.Who, k.Key, k.VOrg, k.Genesis},
		"another organisation": {k.Who, k.Key, acme.VOrg, acme.Genesis}, // code-names-no-organisation
	} {
		if y, err := ReadKeyLine(x.Line()); err != nil || y.Code() == k.Code() {
			t.Errorf("%s: code %s of both, %v", name, y.Code(), err)
		}
	}
	for name, l := range map[string]string{
		"cut short":           line[:len(line)-5],
		"a pass":              strings.Replace(line, KeyLinePrefix, passLinePrefix, 1),
		"nothing":             "",
		"no organisation":     OutsideKey{k.Who, k.Key, k.VOrg, ""}.Line(),
		"another's genesis":   OutsideKey{k.Who, k.Key, k.VOrg, acme.Genesis}.Line(),
		"no key":              OutsideKey{k.Who, "", k.VOrg, k.Genesis}.Line(),
		"a group":             OutsideKey{"group:ci", k.Key, k.VOrg, k.Genesis}.Line(),
		"a name of two lines": OutsideKey{"person:a\nb", k.Key, k.VOrg, k.Genesis}.Line(),
	} {
		if _, err := ReadKeyLine(l); err == nil || !strings.Contains(err.Error(), "nfltr access key") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// forged is a pass of db-1/pg to m that key signed under a certificate it made
// itself, as tm says.
func (r *vendorRig) forged(t testing.TB, m *Identity, key crypto.Signer, tm *x509.Certificate) string {
	t.Helper()
	k, err := m.OutsideKey()
	check(t, err)
	if m == r.ben { // a colleague's
		k.VOrg = ""
	}
	tm.SerialNumber, tm.NotBefore, tm.NotAfter = big.NewInt(3), r.now.Add(-time.Hour), r.now.Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, key.Public(), key)
	check(t, err)
	at := r.now.UTC().Add(-time.Minute).Truncate(time.Second)
	body, err := json.Marshal(passStep{OrgID: r.o.orgID, ID: "p-00000000000000ff", Who: k.Who, Where: "machine:db-1", Service: "pg", Key: k.Key, VOrg: k.VOrg, At: at, NB: at, Until: at.Add(100 * time.Hour), More: 1})
	check(t, err)
	sig, err := crypto.SignMessage(key, rand.Reader, append([]byte(passPrefix), body...), signOpts(key))
	check(t, err)
	raw, err := json.Marshal([]SignedAct{{Body: body, Sig: sig, Cert: der}})
	check(t, err)
	return passLinePrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// A pass that nobody of the customer's signed is not taken: it would be the
// newest, and hide the one that works.
func TestAForgedPassIsNotTaken(t *testing.T) {
	t.Parallel()
	r := newVendorRig(t, outsideRule(2))
	line, _, _ := r.out(t, r.ana, r.eve, PassAsk{For: 4 * time.Hour})
	r.take(t, r.eve, line)
	bens, _ := r.give(t, r.ana, r.ben, PassAsk{More: 1})
	r.take(t, r.ben, bens)
	second, _, _ := r.out(t, r.ben, r.eve, PassAsk{})
	_, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	forged := r.forged(t, r.eve, key, &x509.Certificate{Subject: pkix.Name{CommonName: "ana-1"}})
	relays := r.forged(t, r.eve, key, r.relays())
	refused := func(name, line, want string) {
		t.Helper()
		if _, _, err := r.eve.TakePass(line, r.now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	refused("a stranger's", forged, "nobody of organisation "+r.o.orgID+" gave this pass")
	refused("one under the relay's certificate", relays, "to pass it on again")
	check(t, r.eve.TryTake(forged, r.now)) // what is known of no organisation
	if _, err := r.enter(t, r.eve); err != nil {
		t.Errorf("the pass that works: %v", err)
	}
	r.o.revoked = append(r.o.revoked, r.ana.cert.Leaf.SerialNumber)
	r.now = r.now.Add(time.Minute)
	check(t, r.seen[r.eve].TakeCRL(r.o.crl(t, r.now), r.o.iss, r.now))
	refused("ben's, on ana's who left", second, "revoked the certificate")
	m := load(t, r.fay.dir) // holds nothing of the customer yet
	fays, _, _ := r.out(t, r.ana, m, PassAsk{})
	if _, _, err := m.TakePass(fays, r.now); err == nil || !strings.Contains(err.Error(), "holds no root of organisation") {
		t.Errorf("of an organisation this machine does not hold: %v", err)
	}
	if taken, err := r.eve.TakenPasses(r.now); err != nil || len(taken) != 1 {
		t.Errorf("eve keeps %d passes: %v", len(taken), err)
	}
}

// A pass that ended says nothing over a grant that is in force.
func TestAnEndedPassIsSilentBesideAGrant(t *testing.T) {
	t.Parallel()
	r := newVendorRig(t, outsideRule(2))
	line, p, _ := r.out(t, r.ana, r.eve, PassAsk{For: time.Hour})
	r.take(t, r.eve, line)
	at := p.Until.Add(time.Minute)
	if w := r.eve.CrossPassWord(r.o.orgID, "", "pg", "db-1", at); !strings.Contains(w, `"ana-1" of organisation `+r.o.orgID+"'s pass for db-1/pg ended") {
		t.Errorf("with no grant: %q", w)
	}
	g := r.o.grantCert(t, r.eve.cert.Leaf, "machine:eve-1", "machine:db-1", "pg", at.Add(2*time.Hour), nil)
	check(t, r.eve.TakeCrossOrg(r.o.orgID, r.seen[r.eve], r.o.iss, []*x509.Certificate{g}))
	if w := r.eve.CrossPassWord(r.o.orgID, "", "pg", "db-1", at); w != "" {
		t.Errorf("beside a grant: %q", w)
	}
	if w := r.eve.CrossPassWord(r.o.orgID, p.ID, "pg", "db-1", at); w == "" {
		t.Error("the pass a session presented says nothing")
	}
}

// relays is a certificate of the kind the relay renews one with while the
// issuer is off.
func (r *vendorRig) relays() *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: HostedSignerName}, URIs: []*url.URL{{Scheme: "nfltr", Host: Domain(r.o.orgID), Path: orghosted.SaltURIPath + "c2FsdA"}}}
}

// Nothing goes from one organisation to another on a certificate that the
// relay renewed: the other one could not check it, so each is told at once.
func TestNoPassToAVendorOnTheRelaysCertificate(t *testing.T) {
	t.Parallel()
	r := newVendorRig(t, outsideRule(2))
	eve, err := r.eve.OutsideKey()
	check(t, err)
	line, _, _ := r.out(t, r.ana, r.eve, PassAsk{More: 1})
	r.take(t, r.eve, line)
	taken := r.forged(t, r.ben, r.ana.cert.PrivateKey.(crypto.Signer), r.relays()) // ana's key: ben takes it
	r.take(t, r.ben, taken)
	refused := func(name string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	ask := PassAsk{Service: "pg", Machine: "db-1"}
	refused("ben, on what ana signed under one", r.ben.TryOutside(ask, eve, r.now), "ask them for a new pass")
	for _, m := range []*Identity{r.ana, r.eve} {
		tm := r.relays()
		tm.SerialNumber, tm.NotBefore, tm.NotAfter = big.NewInt(3), r.now.Add(-time.Hour), r.now.Add(time.Hour)
		key := m.cert.PrivateKey.(crypto.Signer)
		der, err := x509.CreateCertificate(rand.Reader, tm, tm, key.Public(), key)
		check(t, err)
		leaf, err := x509.ParseCertificate(der)
		check(t, err)
		m.mu.Lock()
		m.cert = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
		m.mu.Unlock()
	}
	refused("ana gives", r.ana.TryOutside(ask, eve, r.now), "renewed this machine's certificate")
	_, err = r.eve.OutsideKey()
	refused("eve's key", err, "renewed this machine's certificate")
	_, _, err = r.eve.TakePass(line, r.now)
	refused("eve takes", err, "renewed this machine's certificate")
	ask.Org, ask.To = r.o.orgID, "fay-1"
	_, _, err = r.eve.GivePass(ask, r.now)
	refused("eve passes it on", err, "renewed this machine's certificate")
}
