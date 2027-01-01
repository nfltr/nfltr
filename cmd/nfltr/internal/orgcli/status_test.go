// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/mailboxmsg"
	"github.com/nfltr/nfltr/relay/client/orgid"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/internal/platform/filelock"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// relayCRL stands in for the relay's CRL broadcast as a member reads it:
// msg is its newest message (none when nil), err a failed read.
type relayCRL struct {
	msg []byte
	err error
}

func (b *relayCRL) Append(context.Context, string, []byte, mailboxclient.AppendOptions) (mailboxclient.Appended, error) {
	return mailboxclient.Appended{}, errors.New("status appends nothing")
}

func (b *relayCRL) Pull(_ context.Context, box string, _ uint64, _ int, _ time.Duration) ([]mailboxmsg.Envelope, string, error) {
	if b.err != nil || b.msg == nil || !strings.HasSuffix(box, ".crl") {
		return nil, "", b.err
	}
	return []mailboxmsg.Envelope{{Seq: 1, Payload: b.msg}}, "owner", nil
}

func (b *relayCRL) Ack(context.Context, string, uint64) error { return nil }

// publish puts the issuer's current CRL on the relay, as its service does.
func (h *harness) publish() {
	h.t.Helper()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	defer s.Unlock()
	iss, err := s.Open()
	if err != nil {
		h.t.Fatal(err)
	}
	der, err := s.ReadCRL()
	if err != nil || der == nil {
		h.t.Fatalf("no CRL: %v", err)
	}
	h.box.msg, err = json.Marshal(orgid.CRLMessage{CRL: der, Issuer: iss.Cert().Raw})
	if err != nil {
		h.t.Fatal(err)
	}
}

// The outage of 2026-11-14:
// the issuer's own CRL was current and status said so (exit 0) while the
// relay refused its publish and members' CRL lapsed. Status reads the CRL
// as a member does and exits 1 when that one has lapsed, is overdue for
// its successor, lags the issuer's, or the issuer's publish is failing.
func TestStatusJudgesThePublishedCRL(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	for _, n := range []string{"web-1", "web-2"} {
		h.enrol(strings.TrimSpace(h.ok("token", "--name", n, "--group", "web")), n)
	}
	if err := h.revoke("web-1"); err != nil { // CRL #1
		t.Fatal(err)
	}
	status := func(want string) string {
		t.Helper()
		code, out, errs := h.run("", "status")
		if want == "" && code != 0 || want != "" && (code != 1 || !strings.Contains(errs, want)) {
			t.Fatalf("status: exit %d, want %q\n%s%s", code, want, out, errs)
		}
		return out
	}
	status("the published CRL is not known") // nothing serves the issuer: no CRL is on its way
	unlock, err := filelock.TryLock(filepath.Join(h.env.dir, "serve.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	status("") // on its way
	start := h.clock()
	h.setNow(start.Add(orgenrol.PublishGrace + time.Second))
	status("the relay holds none yet")
	h.setNow(start)
	h.publish()
	if out := status(""); !strings.Contains(out, "published CRL #1 next update ") {
		t.Fatalf("status:\n%s", out)
	}

	// The issuer signs #2; a publish in flight is not yet behind.
	if err := h.revoke("web-2"); err != nil {
		t.Fatal(err)
	}
	status("")
	h.setNow(h.clock().Add(orgenrol.PublishGrace + time.Second))
	status("the published CRL #1 lags the issuer's #2")
	h.publish()
	status("")

	// The issuer's publish failing, as its service records it.
	failing := filepath.Join(h.env.dir, "publish-failing.json")
	data, _ := json.Marshal(orgenrol.PublishFailure{Since: h.clock(), Error: "mailbox is a broadcast another machine holds"})
	if err := os.WriteFile(failing, data, 0o600); err != nil {
		t.Fatal(err)
	}
	status("the issuer's publish has failed since")
	_ = os.Remove(failing)

	// Nobody renewed it: overdue for its successor, then lapsed.
	h.setNow(start.Add(orgpki.CRLLife - orgpki.CRLLife/3 + orgenrol.PublishGrace + time.Second))
	status("its successor")
	h.setNow(start.Add(orgpki.CRLLife + time.Second))
	status("the published CRL lapsed")

	h.box.err = errors.New("relay unreachable")
	status("the published CRL is not known")
}

// The issuer's service signs its first CRL, puts its status, then
// publishes the CRL: a status read in between is not an outage. It says
// the CRL is on its way (exit 0), and exits 1 once the relay still holds
// none a publish round after it was signed.
func TestStatusWhileTheFirstCRLIsOnItsWay(t *testing.T) {
	t.Parallel()
	gate := make(chan struct{})
	relay := &approveRelay{moveRelay: &moveRelay{boxes: map[string][]mailboxmsg.Envelope{}, crlGate: gate}}
	h, _ := issuerOn(t, t.Context(), relay, "web") // its CRL signed, the append held
	if code, out, errs := h.run("", "status"); code != 0 || !strings.Contains(out, "published CRL: none yet: CRL #1 is on its way to the relay") {
		t.Errorf("status while the first CRL is on its way: exit %d, want 0\n%s%s", code, out, errs)
	}
	signed := h.clock()
	h.setNow(signed.Add(orgenrol.PublishGrace + time.Minute))
	if code, out, errs := h.run("", "status"); code != 1 || !strings.Contains(errs, "the published CRL is not known") {
		t.Errorf("status once the first CRL is late: exit %d, want 1\n%s%s", code, out, errs)
	}
	h.setNow(signed)
	close(gate)
	waitFor(t, "the issuer publishes its CRL", relay.holdsCRL)
	if out := h.ok("status"); !strings.Contains(out, "published CRL #1 next update ") {
		t.Errorf("status once the CRL is published:\n%s", out)
	}
}

// nfltr org status --json on a member machine: the
// organisation status the relay holds, read and checked as the machine's
// agent takes one, so ops-alerts' outside probe can alert when the issuer
// stops signing: its signed time and issuer key when it verifies, else
// "invalid" (a forged signature) or "unreachable" (the relay not read),
// the id printed and exit 0 each time.
func TestStatusJSONReadsTheRelaysStatus(t *testing.T) {
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	type out struct {
		ID       string `json:"id"`
		SignedAt string `json:"rules_status_signed_at"`
		Issuer   string `json:"rules_status_issuer"`
		Problem  string `json:"rules_status_problem"`
		Error    string `json:"rules_status_error"`
	}
	read := func() out {
		t.Helper()
		var o out
		if err := json.Unmarshal([]byte(bob.ok("status", "--json")), &o); err != nil {
			t.Fatal(err)
		}
		if o.ID == "" {
			t.Fatalf("no id: %+v", o)
		}
		return o
	}
	relay.mu.Lock()
	raw := relay.status
	relay.status, relay.fixed = raw, true
	relay.mu.Unlock()
	var signed orgpki.SignedStatus
	if err := json.Unmarshal(raw, &signed); err != nil {
		t.Fatal(err)
	}
	st, iss, err := orgpki.CheckStatusSignature(signed)
	if err != nil {
		t.Fatal(err)
	}
	if o := read(); o.SignedAt != st.At.UTC().Format(time.RFC3339) || o.Issuer != orgid.KeyFingerprint(iss.PublicKey) || o.Problem != "" || o.ID != st.OrgID {
		t.Fatalf("a fresh status: %+v, want at %s", o, st.At)
	}

	signed.Sig = append([]byte(nil), signed.Sig...)
	signed.Sig[0] ^= 1
	forged, _ := json.Marshal(signed)
	relay.mu.Lock()
	relay.status = forged
	relay.mu.Unlock()
	if o := read(); o.Problem != "invalid" || o.SignedAt != "" || o.Error == "" {
		t.Fatalf("a forged status: %+v", o)
	}

	bob.env.mailbox = func() (orgenrol.Mailbox, error) { return nil, errors.New("dial tcp: connection refused") }
	if o := read(); o.Problem != "unreachable" || !strings.Contains(o.Error, "connection refused") {
		t.Fatalf("the relay unreachable: %+v", o)
	}
}

// nfltr org status warns (exit 0 for it) from 7 days before the issuer
// certificate expires and exits non-zero from 3 days, saying what renews
// it; an issuer far from expiry is no problem.
func TestStatusWarnsBeforeTheIssuerCertificateExpires(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	unlock, err := filelock.TryLock(filepath.Join(h.env.dir, "serve.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	until := iss.Cert().NotAfter
	const renew = "nfltr org issuer renew (with the root)"
	if code, out, errs := h.run("", "status"); code != 0 || strings.Contains(errs, renew) {
		t.Fatalf("a new issuer: exit %d\n%s%s", code, out, errs)
	}
	h.setNow(until.Add(-transportcli.ExpiryWarn + time.Hour))
	if _, out, errs := h.run("", "status"); !strings.Contains(errs, "Warning: the issuer certificate expires") || !strings.Contains(errs, renew) {
		t.Fatalf("%s before it expires, no warning:\n%s%s", transportcli.ExpiryWarn-time.Hour, out, errs)
	}
	h.setNow(until.Add(-transportcli.ExpiryFail))
	if code, out, errs := h.run("", "status"); code != 1 || !strings.Contains(errs, "nfltr org status: the issuer certificate expires") {
		t.Fatalf("%s before it expires: exit %d\n%s%s", transportcli.ExpiryFail, code, out, errs)
	}
}

// nfltr org status on a member machine says which organisation it is in,
// as which machine, and where the whole organisation's status is (its
// issuer's machine); it never sends the person to nfltr org init, which
// refuses there (the two commands sent a member in a circle).
// The relay unreachable, it names nfltr status.
func TestStatusOnAMemberMachineNamesItsOrganisation(t *testing.T) {
	h, relay := grantSetup(t)
	bob := h.joinPerson(t, relay, "bob-mac", "bob@example.com")
	code, out, errs := bob.run("", "status")
	if code != 0 || !strings.Contains(out, "this machine is a member, bob-mac (groups ") ||
		!strings.Contains(out, "nfltr org status on its issuer's machine") || strings.Contains(out+errs, "nfltr org init") {
		t.Fatalf("nfltr org status on a member: exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(out, "organisation "+orgOf(t, h)) {
		t.Fatalf("nfltr org status on a member names no organisation %s:\n%s", orgOf(t, h), out)
	}
	bob.env.mailbox = func() (orgenrol.Mailbox, error) { return nil, errors.New("dial tcp: connection refused") }
	if code, _, errs := bob.run("", "status"); code != 1 || !strings.Contains(errs, "connection refused") || !strings.Contains(errs, "nfltr status checks this machine and its relay") {
		t.Fatalf("nfltr org status on a member, the relay unreachable: exit %d\n%s", code, errs)
	}
}

// orgOf is the organisation id of h's issuer.
func orgOf(t *testing.T, h *harness) string {
	t.Helper()
	var o struct{ ID string }
	if err := json.Unmarshal([]byte(h.ok("status", "--json")), &o); err != nil || o.ID == "" {
		t.Fatalf("org status --json: %v %+v", err, o)
	}
	return o.ID
}

// Gap 11: no command listed the organisation's machines, so a
// refusal that needs a machine name could point at none. nfltr org status
// on the issuer's machine lists each name the issuer issued: its person,
// groups, powers, and live or revoked (nothing secret); revoking a name the
// organisation has not points at it.
func TestStatusListsTheOrganisationsMachines(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web,db", "--recovery-out", filepath.Join(h.tmp, "recovery.key"))
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "web-1", "--group", "web")), "web-1")
	h.enrol(strings.TrimSpace(h.ok("token", "--name", "db-1", "--group", "db")), "db-1")
	if err := h.revoke("web-1"); err != nil {
		t.Fatal(err)
	}
	h.publish()
	_, out, _ := h.run("", "status")
	if !strings.Contains(out, "machines (1 live; nfltr machines revoke <name> ends one):") {
		t.Fatalf("status names no machines:\n%s", out)
	}
	line := func(name string) string {
		for l := range strings.Lines(out) {
			if f := strings.Fields(l); len(f) > 0 && f[0] == name {
				return strings.Join(f, " ")
			}
		}
		t.Fatalf("status lists no %s:\n%s", name, out)
		return ""
	}
	if got, want := line("db-1"), "db-1 person owner groups db may nothing live"; got != want {
		t.Fatalf("db-1: %q, want %q", got, want)
	}
	if got, want := line("web-1"), "web-1 person owner groups web may - revoked"; got != want {
		t.Fatalf("web-1: %q, want %q", got, want)
	}
	_, err := revokeOrgName(h.env, "web-9", h.clock())
	if err == nil || !strings.Contains(err.Error(), "web-9 is not a machine of the organisation: nfltr org status lists them") {
		t.Fatalf("revoke of an unknown name: %v", err)
	}
}
