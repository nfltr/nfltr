// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// hostedBox is the harness's relay with a hosted signer.
type hostedBox struct {
	*relayCRL
	delegate ed25519.PublicKey
	puts     [][]byte
	refuse   error    // the relay refuses each version
	suspends []string // the names suspended
}

func (b *hostedBox) SuspendOrgHosted(_ context.Context, _, name string) error {
	b.suspends = append(b.suspends, name)
	return nil
}

func (b *hostedBox) OrgHostedDelegate(context.Context, string) (ed25519.PublicKey, error) {
	return b.delegate, nil
}

func (b *hostedBox) PutOrgHostedVersion(_ context.Context, _ string, sd []byte) error {
	if b.refuse != nil {
		return b.refuse
	}
	b.puts = append(b.puts, sd)
	return nil
}

// nfltr org delegate: the root signs a version of the issuer's members
// naming the relay's delegate key and gives it to the relay; the first
// run makes the re-date key (0600), after which the issuer's leaves carry
// their entry salt; a revoke shows in the next version. A relay without a
// hosted signer is an error.
func TestOrgDelegate(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	if code, _, errs := h.run("", "delegate"); code != 1 || !strings.Contains(errs, "no hosted signer") {
		t.Fatalf("a relay without a hosted signer: exit %d: %s", code, errs)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedBox{relayCRL: h.box, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "web")), "web-1")
	if c := h.leaf("web-2"); hasSaltURI(c) {
		t.Fatal("a leaf before delegate carries a salt")
	}
	out := h.ok("delegate")
	if !strings.Contains(out, "2 members, 0 revoked") {
		t.Fatalf("delegate: %s", out)
	}
	if fi, err := os.Stat(h.env.dir + "/" + orgissuer.RedateKeyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the re-date key: %v %v", fi, err)
	}
	if c := h.leaf("web-3"); !hasSaltURI(c) {
		t.Fatal("a leaf after delegate carries no salt")
	}
	if err := h.revoke("web-1"); err != nil {
		t.Fatal(err)
	}
	h.ok("delegate")
	held := h.verified(t, hb.puts[len(hb.puts)-1])
	if len(held.Entries) != 2 || len(held.CRL) != 1 || !pub.Equal(ed25519.PublicKey(held.Delegate)) {
		t.Fatalf("after the revoke: %d entries, %d revoked", len(held.Entries), len(held.CRL))
	}
	if first := h.verified(t, hb.puts[0]); first.Number >= held.Number {
		t.Fatalf("numbers %d then %d", first.Number, held.Number)
	}
}

// leaf enrols name in the harness's issuer and returns its certificate.
func (h *harness) leaf(name string) *x509.Certificate {
	h.t.Helper()
	tok := strings.TrimSpace(h.ok("token", "--name", name, "--group", "web"))
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		h.t.Fatal(err)
	}
	c, err := h.redeemCode(tok, name, key, csr)
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

// verified is the version sd carries, verified under the root.
func (h *harness) verified(t *testing.T, b []byte) orghosted.Held {
	t.Helper()
	var sd orghosted.SignedDelegation
	if err := json.Unmarshal(b, &sd); err != nil {
		t.Fatal(err)
	}
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	d, err := orghosted.Verify(sd, iss.Root(), iss.OrgID())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func hasSaltURI(c *x509.Certificate) bool {
	for _, u := range c.URIs {
		if strings.HasPrefix(u.Path, "/salt/") {
			return true
		}
	}
	return false
}

// Auto-sign on change (hosted signer): once the organisation is
// hosted, a revoke made on the root's machine (nfltr machines revoke's
// organisation half) signs and gives the relay the next version with no
// nfltr org delegate; before it (not hosted) nothing is signed.
func TestRevokeRedelegatesAHostedOrganisation(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedBox{relayCRL: h.box, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.leaf("web-1")
	h.leaf("web-2")
	if _, err := revokeOrgName(h.env, "web-2", h.clock()); err != nil {
		t.Fatal(err)
	}
	if len(hb.puts) != 0 {
		t.Fatalf("a revoke in an organisation that is not hosted signed %d versions", len(hb.puts))
	}
	h.ok("delegate")
	var out, errs strings.Builder
	e := h.env
	e.stdout, e.stderr = &out, &errs
	if _, err := revokeOrgName(e, "web-1", h.clock()); err != nil || strings.Contains(errs.String(), "delegate") || !strings.Contains(out.String(), "delegated: version") {
		t.Fatalf("the revoke: %v\n%s%s", err, out.String(), errs.String())
	}
	if len(hb.puts) != 2 {
		t.Fatalf("the revoke gave the relay %d versions after nfltr org delegate's, want 1", len(hb.puts)-1)
	}
	if held := h.verified(t, hb.puts[1]); len(held.CRL) != 2 {
		t.Fatalf("the version after the revoke lists %d revoked, want 2", len(held.CRL))
	}
}

// hostedOver is the access harness's relay with a hosted signer.
type hostedOver struct {
	*approveRelay
	delegate ed25519.PublicKey
	puts     [][]byte
}

func (b *hostedOver) OrgHostedDelegate(context.Context, string) (ed25519.PublicKey, error) {
	return b.delegate, nil
}

func (b *hostedOver) PutOrgHostedVersion(_ context.Context, _ string, sd []byte) error {
	b.puts = append(b.puts, sd)
	return nil
}

// Auto-sign on change (hosted signer): nfltr access allow on the
// root's machine of a hosted organisation signs, with the root's one
// approval (a batch of two: the file root asks at each signature), the
// next version, which carries the new rule, and gives it to
// the relay: no nfltr org delegate.
func TestAccessAllowRedelegatesAHostedOrganisation(t *testing.T) {
	h, relay, _, _ := approveSetup(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedOver{approveRelay: relay, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.ok("delegate")
	h.keys.onePerOpen = true // the file root's: one approval, one signature
	opened := len(h.keys.summaries)
	if code, out, errs := h.access("allow", "web", "web-1/pg"); code != 0 || !strings.Contains(out, "delegated: version") || errs != "" {
		t.Fatalf("allow: %d %q %s", code, out, errs)
	}
	if n := len(h.keys.summaries) - opened; n != 1 {
		t.Fatalf("the allow asked the root %d times, want once", n)
	}
	if len(hb.puts) != 2 {
		t.Fatalf("the allow gave the relay %d versions after nfltr org delegate's, want 1", len(hb.puts)-1)
	}
	var sp orgid.SignedPolicy
	var p orgid.Policy
	held := h.verified(t, hb.puts[1])
	if err := errors.Join(json.Unmarshal(held.Policy, &sp), json.Unmarshal(sp.Body, &p)); err != nil || len(p.Rules) != 1 || p.Rules[0].Service != "pg" {
		t.Fatalf("the version after the allow carries rules %+v (%v)", p.Rules, err)
	}
}

// nfltr org delegate --redate (hosted signer; HostedIssuer.tla
// Redate): with the re-date key alone (no root) the last version's end
// moves to 7 days on, its content (body and root signature) unchanged,
// never past the horizon the root signed; past the horizon it is refused
// and names nfltr org delegate.
func TestOrgDelegateRedate(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedBox{relayCRL: h.box, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	if code, _, errs := h.run("", "delegate", "--redate"); code != 1 || !strings.Contains(errs, "nfltr org delegate") {
		t.Fatalf("--redate before any version: exit %d: %s", code, errs)
	}
	h.ok("delegate")
	t0 := h.clock()
	var first orghosted.SignedDelegation
	if err := json.Unmarshal(hb.puts[0], &first); err != nil {
		t.Fatal(err)
	}
	opened := len(h.keys.summaries)
	h.setNow(t0.Add(48 * time.Hour))
	if out := h.ok("delegate", "--redate"); !strings.Contains(out, "content unchanged") {
		t.Fatalf("--redate: %s", out)
	}
	if len(h.keys.summaries) != opened {
		t.Fatal("--redate opened the root")
	}
	var sd orghosted.SignedDelegation
	if err := json.Unmarshal(hb.puts[1], &sd); err != nil {
		t.Fatal(err)
	}
	held := h.verified(t, hb.puts[1])
	if string(sd.Body) != string(first.Body) || string(sd.Sig) != string(first.Sig) || !held.Until.Equal(t0.Add(48*time.Hour+orghosted.DelegationLife)) {
		t.Fatalf("re-dated to %s, content changed %v", held.Until, string(sd.Body) != string(first.Body))
	}
	h.setNow(t0.Add(orghosted.HorizonLife - time.Hour))
	h.ok("delegate", "--redate")
	if held := h.verified(t, hb.puts[2]); !held.Until.Equal(held.Horizon) {
		t.Fatalf("re-dated to %s, past the horizon %s", held.Until, held.Horizon)
	}
	h.setNow(t0.Add(orghosted.HorizonLife + time.Hour))
	if code, _, errs := h.run("", "delegate", "--redate"); code != 1 || !strings.Contains(errs, "past its horizon") {
		t.Fatalf("--redate past the horizon: exit %d: %s", code, errs)
	}
}

// Auto-sign on change (hosted re-date): nfltr people remove on the
// root's machine of a hosted organisation signs, under the removal's one
// approval, the next version, whose CRL lists the person's machine, and
// gives it to the relay: no nfltr org delegate.
func TestPeopleRemoveRedelegatesAHostedOrganisation(t *testing.T) {
	h, relay, _, _ := approveSetup(t)
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	idp.Now = func() time.Time { return h.clock() }
	h.ok("sso", "add", "--id", "idp", "--issuer", idp.URL, "--client-id", "nfltr-cli", "--groups", "web")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedOver{approveRelay: relay, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.ok("delegate")
	_, invite, _ := h.people("invite", "ana@example.com")
	if code, out, errs := join(h.device(t), invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("join: %d %q %s", code, out, errs)
	}
	h.env.relay = func() (relayAPI, error) { return &fakeRelay{}, nil }
	h.keys.onePerOpen = true // the file root's: one approval, one signature
	opened, puts := len(h.keys.summaries), len(hb.puts)
	if code, out, errs := h.people("remove", "ana@example.com"); code != 0 || !strings.Contains(out, "delegated: version") || errs != "" {
		t.Fatalf("remove: %d %q %s", code, out, errs)
	}
	if n := len(h.keys.summaries) - opened; n != 1 {
		t.Fatalf("the removal asked the root %d times, want once", n)
	}
	if len(hb.puts) != puts+1 {
		t.Fatalf("the removal gave the relay %d versions, want 1", len(hb.puts)-puts)
	}
	if held := h.verified(t, hb.puts[len(hb.puts)-1]); len(held.CRL) != 1 {
		t.Fatalf("the version after the removal lists %d revoked, want 1", len(held.CRL))
	}
}

// syncBox is hostedBox safe for KeepRedated's goroutine.
type syncBox struct {
	*relayCRL
	delegate ed25519.PublicKey
	mu       sync.Mutex
	puts     [][]byte
}

func (b *syncBox) OrgHostedDelegate(context.Context, string) (ed25519.PublicKey, error) {
	return b.delegate, nil
}

func (b *syncBox) PutOrgHostedVersion(_ context.Context, _ string, sd []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.puts = append(b.puts, sd)
	return nil
}

func (b *syncBox) put(i int) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if i >= len(b.puts) {
		return nil
	}
	return b.puts[i]
}

// syncLog is a log buffer safe for KeepRedated's goroutine.
type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *syncLog) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// Re-date automatically (hosted re-date; HostedIssuer.tla Redate):
// while nfltr up runs on the root's machine (transportcli.KeepRedated),
// it re-dates the hosted version, content unchanged and no root, once the
// version ends within 6 days, up to the horizon the root signed; past the
// horizon it logs, once, the one command to run there.
func TestUpRedatesTheHostedVersion(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &syncBox{relayCRL: h.box, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.ok("delegate")
	t0, opened := h.clock(), len(h.keys.summaries)
	var logs syncLog
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		transportcli.KeepRedated(ctx, h.env.dir, hb, slog.New(slog.NewTextHandler(&logs, nil)), h.clock, 5*time.Millisecond)
	}()
	defer func() { cancel(); <-done }()
	h.setNow(t0.Add(12 * time.Hour))
	time.Sleep(50 * time.Millisecond)
	if hb.put(1) != nil {
		t.Fatal("re-dated a version that ends in 6.5 days")
	}
	h.setNow(t0.Add(25 * time.Hour))
	waitFor(t, "the re-date a day on", func() bool { return hb.put(1) != nil })
	if held := h.verified(t, hb.put(1)); !held.Until.Equal(t0.Add(25*time.Hour + orghosted.DelegationLife)) {
		t.Fatalf("re-dated to %s", held.Until)
	}
	h.setNow(t0.Add(orghosted.HorizonLife - time.Hour))
	waitFor(t, "the re-date by the horizon", func() bool { return hb.put(2) != nil })
	if held := h.verified(t, hb.put(2)); !held.Until.Equal(held.Horizon) {
		t.Fatalf("re-dated to %s, its horizon %s", held.Until, held.Horizon)
	}
	h.setNow(t0.Add(orghosted.HorizonLife + time.Hour))
	waitFor(t, "the past-horizon line", func() bool { return strings.Contains(logs.String(), "past its horizon") })
	time.Sleep(50 * time.Millisecond)
	if l := logs.String(); strings.Count(l, "past its horizon") != 1 || !strings.Contains(l, "nfltr org delegate on this machine") || hb.put(3) != nil {
		t.Fatalf("past the horizon: %s", l)
	}
	if len(h.keys.summaries) != opened {
		t.Fatal("the re-date opened the root")
	}
}

// A re-date never extends a version that lists a member the issuer has
// revoked since (a removal through the member log, which the root did
// not sign): it names nfltr org delegate, as nfltr org status does. A
// member who joined since does not stop it; nfltr org status warns of it.
func TestRedateRefusesAVersionListingARevokedMember(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedBox{relayCRL: h.box, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.leaf("web-1")
	h.ok("delegate")
	t0 := h.clock()
	h.leaf("web-2")
	h.setNow(t0.Add(time.Hour))
	h.ok("delegate", "--redate")
	if _, out, errs := h.run("", "status"); !strings.Contains(out, "hosted: version") || !strings.Contains(errs, "1 member(s) joined since version") || strings.Contains(errs, "pending root signature") {
		t.Fatalf("nfltr org status with web-2 joined since: %s%s", out, errs)
	}
	if err := h.revoke("web-1"); err != nil {
		t.Fatal(err)
	}
	// nfltr up says so at once, before the version is due a re-date
	if _, err := transportcli.RedateHosted(h.env.dir, hb, t0.Add(2*time.Hour), 6*24*time.Hour); err == nil || !strings.Contains(err.Error(), "nfltr org delegate on this machine") {
		t.Fatalf("nfltr up's re-date with web-1 revoked since: %v", err)
	}
	h.setNow(t0.Add(2 * time.Hour))
	if code, _, errs := h.run("", "delegate", "--redate"); code != 1 || !strings.Contains(errs, "removed since, pending root signature") || !strings.Contains(errs, "nfltr org delegate on this machine") {
		t.Fatalf("--redate with web-1 revoked since: exit %d: %s", code, errs)
	}
	if _, _, errs := h.run("", "status"); !strings.Contains(errs, "1 member(s) removed, pending root signature") || !strings.Contains(errs, "nfltr org delegate signs them out") {
		t.Fatalf("nfltr org status with web-1 revoked since: %s", errs)
	}
	n := len(hb.puts)
	h.ok("delegate")
	h.setNow(t0.Add(3 * time.Hour))
	h.ok("delegate", "--redate")
	if len(hb.puts) != n+2 {
		t.Fatalf("after nfltr org delegate: %d versions given, want 2", len(hb.puts)-n)
	}
}

// hostedStatusBox is approveRelay with a hosted signer.
type hostedStatusBox struct {
	*approveRelay
	signer hostedBox
	silent error // it does not name its delegate key, so no version is signed
}

func (b *hostedStatusBox) OrgHostedDelegate(ctx context.Context, org string) (ed25519.PublicKey, error) {
	if b.silent != nil {
		return nil, b.silent
	}
	return b.signer.OrgHostedDelegate(ctx, org)
}

func (b *hostedStatusBox) PutOrgHostedVersion(ctx context.Context, org string, sd []byte) error {
	return b.signer.PutOrgHostedVersion(ctx, org, sd)
}

// A rule removed while the root cannot sign the next version (the relay does
// not answer): the version before it, which holds the rule, is not re-dated, nfltr org status
// says so, and nfltr org delegate ends it. A rule added since holds nothing
// back.
func TestRedateRefusesAVersionHoldingARemovedRule(t *testing.T) {
	t.Parallel()
	h, relay, _, _ := approveSetup(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedStatusBox{approveRelay: relay, signer: hostedBox{delegate: pub}}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.accessOK("allow", "web", "web-1/pg")
	h.ok("delegate")
	t0 := h.clock()
	hb.silent = errors.New("relay unreachable")
	if code, _, errs := h.access("allow", "web", "web-1/ssh"); code != 0 || !strings.Contains(errs, "the version before it") {
		t.Fatalf("a rule added, no version signed: %d %s", code, errs)
	}
	hb.silent = nil
	h.setNow(t0.Add(time.Hour))
	h.ok("delegate", "--redate")
	hb.silent = errors.New("relay unreachable")
	if code, _, errs := h.access("remove", "web", "web-1/pg"); code != 0 || !strings.Contains(errs, "run nfltr org delegate") {
		t.Fatalf("a rule removed, no version signed: %d %s", code, errs)
	}
	hb.silent = nil
	h.setNow(t0.Add(2 * time.Hour))
	if code, _, errs := h.run("", "delegate", "--redate"); code != 1 || !strings.Contains(errs, "1 access rule(s) removed since, pending root signature") {
		t.Fatalf("--redate with a rule removed since: exit %d: %s", code, errs)
	}
	if _, _, errs := h.run("", "status"); !strings.Contains(errs, "1 access rule(s) removed, pending root signature") {
		t.Fatalf("nfltr org status with a rule removed since: %s", errs)
	}
	h.ok("delegate")
	h.setNow(t0.Add(3 * time.Hour))
	h.ok("delegate", "--redate")
}

// A version the relay did not take is given to it again by nfltr up's next
// round (RedateHosted), not when its re-date is due, and once.
func TestVersionNotTakenIsGivenAgain(t *testing.T) {
	t.Parallel()
	h, relay, _, _ := approveSetup(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedStatusBox{approveRelay: relay, signer: hostedBox{delegate: pub}}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.accessOK("allow", "web", "web-1/pg")
	h.ok("delegate")
	hb.signer.refuse = errors.New("relay unreachable")
	if code, out, errs := h.access("remove", "web", "web-1/pg"); code != 0 || !strings.Contains(errs, "the relay did not take the version") || !strings.Contains(out, hostedBound) {
		t.Fatalf("a rule removed, its version refused: %d %s", code, errs)
	}
	const due = 6 * 24 * time.Hour
	if _, err := transportcli.RedateHosted(h.env.dir, hb, h.clock(), due); err == nil {
		t.Fatal("given again while the relay refuses it: no error")
	}
	hb.signer.refuse = nil
	n := len(hb.signer.puts)
	if did, err := transportcli.RedateHosted(h.env.dir, hb, h.clock(), due); err != nil || !strings.Contains(did, "is with it now") {
		t.Fatalf("the next round: %q %v", did, err)
	}
	if did, err := transportcli.RedateHosted(h.env.dir, hb, h.clock(), due); err != nil || did != "" || len(hb.signer.puts) != n+1 {
		t.Fatalf("the round after it: %q %v, %d versions given, want 1", did, err, len(hb.signer.puts)-n)
	}
	if held := h.verified(t, hb.signer.puts[n]); strings.Contains(string(held.Policy), "web-1/pg") || len(held.Policy) == 0 {
		t.Fatalf("the version given again holds the policy %s", held.Policy)
	}
}

// A change made on the root's machine whose version the relay does not
// take stays made, and says so with the command that fixes it (GUIDE AND
// GUARD): nfltr org delegate.
func TestRedelegateRefusedNamesTheFix(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedBox{relayCRL: h.box, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	h.leaf("web-1")
	h.ok("delegate")
	hb.refuse = errors.New("relay unreachable")
	var out, errs strings.Builder
	e := h.env
	e.stdout, e.stderr = &out, &errs
	if _, err := revokeOrgName(e, "web-1", h.clock()); err != nil {
		t.Fatalf("the revoke: %v", err)
	}
	if !strings.Contains(errs.String(), "relay unreachable") || !strings.HasSuffix(strings.TrimSpace(errs.String()), "run nfltr org delegate") {
		t.Fatalf("the refused version's line: %q", errs.String())
	}
	hb.refuse = nil
	h.ok("delegate")
	if held := h.verified(t, hb.puts[len(hb.puts)-1]); len(held.CRL) != 1 {
		t.Fatalf("after nfltr org delegate the version lists %d revoked, want 1", len(held.CRL))
	}
}

// Suspend and resume (the relay server's spec/HostedIssuer Suspend,
// Resume): nfltr org delegate --suspend asks the relay's
// hosted signer to renew a member no more and names the resume; --resume
// signs the next version with the member's entry in its resume list. Each
// refuses, before it gives the relay anything or asks the root, a name that is no member
// and an organisation not yet hosted, naming the command that fixes it.
func TestOrgDelegateSuspendAndResume(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	hb := &hostedBox{relayCRL: h.box, delegate: pub}
	h.env.mailbox = func() (orgenrol.Mailbox, error) { return hb, nil }
	for _, op := range []string{"--suspend", "--resume"} {
		if code, _, errs := h.run("", "delegate", op, "web-1"); code != 1 || !strings.Contains(errs, "run nfltr org delegate first") {
			t.Fatalf("%s before the organisation is hosted: exit %d: %s", op, code, errs)
		}
	}
	h.ok("delegate")
	web1 := h.leaf("web-1") // hosted: its leaf carries its entry salt
	h.ok("delegate")
	for _, args := range [][]string{{"--suspend", "web-1", "--resume", "web-1"}, {"--redate", "--resume", "web-1"}, {"--suspend", "web-1", "extra"}} {
		if code, _, errs := h.run("", append([]string{"delegate"}, args...)...); code != 2 || !strings.Contains(errs, "usage: nfltr org delegate") {
			t.Fatalf("%v: exit %d: %s", args, code, errs)
		}
	}
	for _, op := range []string{"--suspend", "--resume"} {
		if code, _, errs := h.run("", "delegate", op, "nobody"); code != 1 || !strings.Contains(errs, "not a member") || !strings.Contains(errs, "nfltr people list") {
			t.Fatalf("%s of no member: exit %d: %s", op, code, errs)
		}
	}
	if len(hb.suspends) != 0 || len(hb.puts) != 2 {
		t.Fatalf("a refusal reached the relay: %d suspends, %d versions", len(hb.suspends), len(hb.puts))
	}
	out := h.ok("delegate", "--suspend", "web-1")
	if len(hb.suspends) != 1 || hb.suspends[0] != "web-1" || !strings.Contains(out, "nfltr org delegate --resume web-1") {
		t.Fatalf("suspend: %v: %s", hb.suspends, out)
	}
	out = h.ok("delegate", "--resume", "web-1")
	held := h.verified(t, hb.puts[len(hb.puts)-1])
	e, err := orghosted.LeafEntry(web1)
	if err != nil || len(hb.puts) != 3 || len(held.Resume) != 1 || string(held.Resume[0]) != string(e) || !strings.Contains(out, "resumed: web-1") {
		t.Fatalf("resume: %d versions, resume %x, want %x: %v %s", len(hb.puts), held.Resume, e, err, out)
	}
	h.ok("delegate")
	if held := h.verified(t, hb.puts[len(hb.puts)-1]); len(held.Resume) != 0 {
		t.Fatal("a version after the resume resumes again")
	}
}

// nfltr org delegate is the path for an organisation with no machine on
// all the time (the relay renews members while the root's machine is
// off), so org's help names it and a mistyped command lists it (it
// was hidden).
func TestOrgHelpNamesDelegate(t *testing.T) {
	var out, errs strings.Builder
	if code := run([]string{"--help"}, env{stdout: &out, stderr: &errs}); code != 0 {
		t.Fatalf("org --help: exit %d", code)
	}
	help := strings.Join(strings.Fields(out.String()), " ")
	for _, want := range []string{"delegate [--suspend NAME | --resume NAME]", "no machine on all the time"} {
		if !strings.Contains(help, want) {
			t.Errorf("org help lacks %q:\n%s", want, out.String())
		}
	}
	errs.Reset()
	if code := run([]string{"delegat"}, env{stdout: &out, stderr: &errs}); code != 2 || !strings.Contains(errs.String(), "delegate") {
		t.Errorf("org delegat: exit %d, %q: want a refusal naming delegate", code, errs.String())
	}
}
