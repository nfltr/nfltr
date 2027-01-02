// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/client/machinecert/machinecerttest"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

func (h *harness) people(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	e := h.env
	e.stdout, e.stderr = &out, &errb
	return runPeople(args, e), out.String(), errb.String()
}

// device is a second machine of the test's relay: its own config
// directory and relay key, its browser an HTTP client that follows the
// IdP's redirect to the sign-in's loopback.
func (h *harness) device(t *testing.T) env {
	t.Helper()
	kr, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := h.env
	d.dir = filepath.Join(t.TempDir(), "org")
	d.relayKey = func() (crypto.PublicKey, error) { return kr.Public(), nil }
	d.open = func(url string) error {
		go func() {
			if resp, err := http.Get(url); err == nil { // #nosec G107 -- the test IdP's loopback URL
				resp.Body.Close()
			}
		}()
		return nil
	}
	d.prompt = func(string) ([]byte, error) { return nil, errors.New("no terminal in tests") }
	return d
}

func join(d env, stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	d.stdin, d.stdout, d.stderr = strings.NewReader(stdin), &out, &errb
	return runJoin(args, d), out.String(), errb.String()
}

// peopleSetup is an organisation whose issuer serves on the test's relay,
// with a sign-in rule at an in-process IdP signing in email.
func peopleSetup(t *testing.T, email string) (*harness, *idptest.IdP) {
	t.Helper()
	h, _, _, _ := approveSetup(t)
	return h, idpRule(t, h, email)
}

// idpRule is an IdP that signs email in, with its sign-in rule at h.
func idpRule(t *testing.T, h *harness, email string) *idptest.IdP {
	t.Helper()
	idp := idptest.New(email)
	t.Cleanup(idp.Close)
	idp.Now = func() time.Time { return h.clock() }
	if out := h.ok("sso", "add", "--id", "idp", "--issuer", idp.URL, "--client-id", "nfltr-cli", "--groups", "web"); !strings.Contains(out, "sign-in rule idp") {
		t.Fatalf("sso add: %q", out)
	}
	return idp
}

// The people journey through real processes' code
// (relay
// spec/people/People.tla): the owner invites (one root signature naming
// the act), the person's machine joins by the invite and a sign-in at the
// IdP, the owner makes them admin and removes them; the roster and the
// audit show each act; an invite twice, a join with a spent invite and a
// second removal are refused with what to do.
func TestPeopleInviteJoinSetRemove(t *testing.T) {
	h, _ := peopleSetup(t, "ana@example.com")
	if code, out, _ := h.people("list"); code != 0 || !strings.Contains(out, "Only you so far") {
		t.Fatalf("list before anyone: %d %q", code, out)
	}
	code, invite, errs := h.people("invite", "Ana@Example.com")
	if code != 0 || !strings.HasPrefix(invite, "invite nfltr-org-invite-v1.") || !strings.Contains(errs, "run: curl -fsSL https://nfltr.xyz/install.sh | sh -s -- login --join -   Paste this invite") || !strings.Contains(errs, JoinGuideURL) {
		t.Fatalf("invite: %d %q %s", code, invite, errs)
	}
	if got := h.keys.summaries[len(h.keys.summaries)-1]; !strings.HasPrefix(got, "invite ana@example.com as member in organisation o-") {
		t.Fatalf("the root was asked to sign %q", got)
	}
	// The invite's own entry names every power for the person's machine: one
	// that names none would give it none (orglog Machine.May).
	lines := h.memberLines(t)
	var inv orglog.Invite
	if e, err := orglog.Parse(lines[len(lines)-1]); err != nil || e.Op != orglog.OpInvite || json.Unmarshal(e.Body, &inv) != nil || !slices.Equal(inv.May, orglog.Powers()) {
		t.Fatalf("the member log's invite names the powers %v (%v), want %v", inv.May, err, orglog.Powers())
	}
	if _, out, _ := h.people("list"); !strings.Contains(out, "ana@example.com") || !strings.Contains(out, "invited, expires") {
		t.Fatalf("list after the invite: %q", out)
	}
	if code, _, errs := h.people("invite", "ana@example.com"); code != 1 || !strings.Contains(errs, "has an open invite") {
		t.Fatalf("a second invite: %d %s", code, errs)
	}

	d := h.device(t)
	code, out, errs := join(d, invite, "--invite-file", "-")
	if code != 0 || !strings.Contains(out, "joined organisation o-") || !strings.Contains(out, "ana@example.com (nfltr-1)") || !strings.Contains(out, "\nNext: nfltr services lists what is online") {
		t.Fatalf("join: %d %q %s", code, out, errs)
	}
	for _, m := range h.memberState(t).Machines { // the log's join took the sign-in rule's groups its invite named
		if m.Machine == "nfltr-1" && (len(m.Groups) != 1 || m.Groups[0] != "web") {
			t.Fatalf("nfltr-1 in groups %v, want the rule's [web]", m.Groups)
		}
	}
	if code, _, errs := join(h.device(t), invite, "--invite-file", "-"); code != 1 || !strings.Contains(errs, "redeemed already") || !strings.Contains(errs, "ask whoever invited you for a new invite") {
		t.Fatalf("a join with the spent invite: %d %s", code, errs)
	}
	if code, _, errs := join(d, invite, "--invite-file", "-"); code != 1 || !strings.Contains(errs, "in organisation o-") {
		t.Fatalf("a second join on the joined machine: %d %s", code, errs)
	}
	if _, out, _ := h.people("list"); !strings.Contains(out, "ana@example.com") || !strings.Contains(out, "member  nfltr-1") {
		t.Fatalf("list after the join: %q", out)
	}

	if code, out, errs := h.people("set", "ana@example.com", "admin"); code != 0 || !strings.Contains(out, "admin from now") {
		t.Fatalf("set admin: %d %q %s", code, out, errs)
	}
	if code, _, errs := h.people("set", "ana@example.com", "admin"); code != 1 || !strings.Contains(errs, "admin already") {
		t.Fatalf("set admin again: %d %s", code, errs)
	}
	relay := &fakeRelay{machines: []personMachine{{ID: "m-ana", Name: "ana-mac", Person: "ana@example.com", OrgName: "nfltr-1"}}}
	h.env.relay = func() (relayAPI, error) { return relay, nil }
	code, out, errs = h.people("remove", "ana@example.com")
	if code != 0 || !strings.Contains(out, "nfltr-1: organisation certificate revoked") || !strings.Contains(out, "ana-mac (m-ana): relay credential revoked") ||
		!strings.Contains(out, "grants: none held or approved") || !strings.Contains(out, "Out of reach") {
		t.Fatalf("remove: %d %q %s", code, out, errs)
	}
	// The issuer answers the removal, then signs the CRL at its next round
	// (orgenrol's maintain): the CRL lists the certificate soon after, not
	// at the answer (red on a loaded Mac).
	waitFor(t, "the CRL after the removal lists the certificate", func() bool {
		der, err := os.ReadFile(filepath.Join(h.env.dir, orgissuer.CRLFile))
		if err != nil {
			return false
		}
		crl, err := x509.ParseRevocationList(der)
		return err == nil && len(crl.RevokedCertificateEntries) > 0
	})
	// The member log removes her too: every verifier refuses her
	// machine from its log, whatever CRL it holds.
	if st := h.memberState(t); !st.RemovedPersons["ana@example.com"] {
		t.Fatal("the member log does not remove ana")
	}
	if code, _, errs := h.people("remove", "ana@example.com"); code != 1 || !strings.Contains(errs, "not in the organisation") {
		t.Fatalf("a second removal: %d %s", code, errs)
	}
	if code, _, errs := h.people("invite", "ana@example.com"); code != 1 || !strings.Contains(errs, "nfltr people invite OTHER-EMAIL") {
		t.Fatalf("re-inviting a removed person: %d %s", code, errs)
	}
	if _, out, _ := h.people("list", "--json"); !strings.Contains(out, `"email":"ana@example.com","role":"admin","removed":true`) {
		t.Fatalf("list --json after the removal: %q", out)
	}
}

// An invited person's machine has one name: the organisation's is the
// relay's, so it serves without a second enrolment and is revoked by the
// name people see. When the organisation gave that name to a machine
// before, the join says both names, what each is, and that revoke takes
// either.
func TestInvitedMachineHasItsRelayName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		given bool
	}{{"free", false}, {"given before", true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h, _ := peopleSetup(t, "ana@example.com")
			relay, want := "ana-laptop", "ana-laptop"
			if c.given {
				for _, m := range h.memberState(t).Machines {
					relay = m.Machine
				}
				want = relay + "-2"
			}
			code, invite, errs := h.people("invite", "ana@example.com")
			if code != 0 {
				t.Fatalf("invite: %d %s", code, errs)
			}
			d := h.device(t)
			d.self = func() (string, error) { return relay, nil }
			code, out, errs := join(d, invite, "--invite-file", "-")
			if code != 0 || !strings.Contains(out, "ana@example.com ("+want+")") {
				t.Fatalf("join: %d %q %s", code, out, errs)
			}
			two := "This machine is " + want + " in the organisation and " + relay + " at the relay"
			if strings.Contains(out, two) != c.given || !strings.Contains(out, "Next: nfltr services lists what is online") || c.given && !strings.Contains(out, "nfltr machines revoke takes either name") {
				t.Fatalf("the join says %q", out)
			}
			if !slices.ContainsFunc(slices.Collect(maps.Values(h.memberState(t).Machines)), func(m orglog.Machine) bool { return m.Machine == want }) {
				t.Fatalf("the member log has no %s", want)
			}
		})
	}
}

// A person whose only machine was revoked comes back by one way, a new
// invite to the same address: refused while a machine of theirs is live,
// naming its revoke; then taken with the role they have, on the revoked
// machine itself (its dead enrolment set aside, its refused relay enrolment
// made again by the invite's code) under a name of its own. The next revoke
// and invite do the same again.
func TestPersonWithARevokedMachineComesBack(t *testing.T) {
	t.Parallel()
	const ana = "ana@example.com"
	h, _ := peopleSetup(t, ana)
	h.env.relayCode = func(name string) (string, error) {
		return FormatMachineCode(MachineCode{Code: "enr_" + name, Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444", Pin: "ab12"}), nil
	}
	d := h.device(t)
	machinecerttest.Save(t, filepath.Dir(d.dir), "relay.example") // enrolled at the relay already
	var enrolled, refused int
	live := false
	d.enrolCode = func(text []byte, _ string, _ io.Writer) error { // the relay refuses it once its name is revoked
		if live {
			refused++
			return ErrAtRelay
		}
		enrolled++
		return nil
	}
	d.self = func() (string, error) { return "ana-laptop", nil }
	name, role := "ana-laptop", orgpki.RoleMember
	for _, next := range []string{"ana-laptop-2", "ana-laptop-3", ""} {
		args := []string{"invite", ana}
		code, invite, errs := h.people(args...)
		if code != 0 || !strings.Contains(errs, "invited "+ana+" as "+role) {
			t.Fatalf("invite: %d %s", code, errs)
		}
		if back := name != "ana-laptop"; back { // its relay code ran out: again, never by people remove
			first := invite
			if strings.Contains(errs, "people remove") || !strings.Contains(errs, "nfltr people invite "+ana+" again, which ends this invite") {
				t.Fatalf("the invite says how to make another: %s", errs)
			}
			if code, invite, errs = h.people(args...); code != 0 || !strings.Contains(errs, "cancelled "+ana+"'s earlier invite") {
				t.Fatalf("invite again: %d %s", code, errs)
			}
			live = false
			if code, _, errs := join(d, first, "--invite-file", "-"); code != 1 || !strings.Contains(errs, "cancelled") {
				t.Fatalf("a join by the earlier invite: %d %s", code, errs)
			}
		}
		code, out, errs := join(d, invite, "--invite-file", "-")
		if code != 0 || !strings.Contains(out, ana+" ("+name+")") {
			t.Fatalf("join as %s: %d %q %s", name, code, out, errs)
		}
		if _, out, _ := h.people("list"); !regexp.MustCompile(`(?m)^` + ana + ` +` + role + ` +` + name + `$`).MatchString(out) {
			t.Fatalf("list, want %s the %s's only machine: %q", name, role, out)
		}
		if role == orgpki.RoleMember { // back later as the admin they are now
			if code, _, errs := h.people("set", ana, "admin"); code != 0 {
				t.Fatalf("set admin: %d %s", code, errs)
			}
			role = orgpki.RoleAdmin
		}
		code, _, errs = h.people("invite", ana)
		if code != 1 || !strings.Contains(errs, "nfltr machines revoke "+name+", then this invite again") || !strings.Contains(errs, "nothing was signed") {
			t.Fatalf("invite with %s live: %d %s", name, code, errs)
		}
		live = true
		if code, _, errs := join(d, invite, "--invite-file", "-"); code != 1 || !strings.Contains(errs, "in organisation o-") {
			t.Fatalf("a join on the live machine: %d %s", code, errs)
		}
		h.revokeMember(t, d)
		live, name = false, next
	}
	if enrolled < 2 || refused != 3 {
		t.Fatalf("enrolled at the relay again %d times, want it after each revoke, and kept %d times, want 3", enrolled, refused)
	}
	if code, _, errs := h.people("remove", ana); code != 0 {
		t.Fatalf("remove: %d %s", code, errs)
	}
	if code, _, errs := h.people("invite", ana); code != 1 || !strings.Contains(errs, "was removed") {
		t.Fatalf("a removed person: %d %s", code, errs)
	}
}

// revokeMember is nfltr machines revoke of d on an admin issuer's machine:
// the CRL lists it and the member log no longer admits it.
func (h *harness) revokeMember(t *testing.T, d env) {
	t.Helper()
	m, err := orgmachine.Open(filepath.Join(d.dir, "machine"))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := m.Current()
	if err := h.revoke(old.Subject.CommonName); err != nil {
		t.Fatal(err)
	}
	s, err := orgissuer.Lock(h.env.dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := s.Open()
	if err == nil {
		_, err = h.removeFromLog(iss, old)
	}
	s.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the published log without "+old.Subject.CommonName, func() bool {
		return codeOutOfLog(m.OrgID(), d, time.Second)(m)
	})
}

// The relay code in an invite names a machine no machine of the
// organisation was: the relay refuses a removed one's name.
func TestInviteCodeNamesAFreeMachine(t *testing.T) {
	t.Parallel()
	h, _ := peopleSetup(t, "ana@example.com")
	var minted []string
	h.env.relayCode = func(name string) (string, error) {
		minted = append(minted, name)
		return "", errNoRelayCode
	}
	taken := ""
	for _, m := range h.memberState(t).Machines {
		taken = m.Machine
	}
	if code, _, errs := h.people("invite", taken+"@example.com"); code != 0 || len(minted) != 1 || minted[0] != taken+"-2" {
		t.Fatalf("invite: %d %s, codes minted for %q, want [%s-2]", code, errs, minted, taken)
	}
}

// Removing a person whose invite is still open cancels it in the member log
// too, by the root's own entry, so no member takes a join by it (relay
// spec/rootheld/OneShotUse.tla NoUseAfterCancel); the invite then enrols no
// machine, and the person can be invited again.
func TestPeopleRemoveCancelsTheOpenInvite(t *testing.T) {
	t.Parallel()
	h, _ := peopleSetup(t, "ana@example.com")
	code, invite, errs := h.people("invite", "ana@example.com")
	if code != 0 {
		t.Fatalf("invite: %d %s", code, errs)
	}
	if open := h.memberState(t).OpenInvites("ana@example.com", h.clock()); len(open) != 1 {
		t.Fatalf("ana's invite in the member log: %v", open)
	}
	if code, _, errs := h.people("remove", "ana@example.com"); code != 0 {
		t.Fatalf("remove: %d %s", code, errs)
	}
	if open := h.memberState(t).OpenInvites("ana@example.com", h.clock()); len(open) != 0 {
		t.Fatalf("the member log still holds ana's invite open: %v", open)
	}
	if code, _, errs := join(h.device(t), invite, "--invite-file", "-"); code != 1 || !strings.Contains(errs, "cancelled") {
		t.Fatalf("a join by the cancelled invite: %d %s", code, errs)
	}
	if code, _, errs := h.people("invite", "ana@example.com"); code != 0 {
		t.Fatalf("a new invite after the cancel: %d %s", code, errs)
	}
}

// An invite to a file is 0600 and joins as the printed one does; an admin
// invite asks the root to sign an admin's.
func TestPeopleInviteToAFile(t *testing.T) {
	h, _ := peopleSetup(t, "lee@example.com")
	path := filepath.Join(h.tmp, "lee.invite")
	if code, out, errs := h.people("invite", "lee@example.com", "--admin", "--out", path); code != 0 || !strings.Contains(out, "in "+path) || strings.Contains(out, "nfltr-org-invite-v1.") {
		t.Fatalf("invite --out: %d %q %s", code, out, errs)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the invite file: %v %v", fi, err)
	}
	if got := h.keys.summaries[len(h.keys.summaries)-1]; !strings.HasPrefix(got, "invite lee@example.com as admin") {
		t.Fatalf("the root was asked to sign %q", got)
	}
	if code, out, errs := join(h.device(t), "", "--invite-file", path); code != 0 || !strings.Contains(out, "lee@example.com") {
		t.Fatalf("join from the file: %d %q %s", code, out, errs)
	}
	if _, out, _ := h.people("list"); !strings.Contains(out, "admin   nfltr-1") {
		t.Fatalf("list: %q", out)
	}
}

// Refusals say what to do: no issuer here, no sign-in rule, usage, the
// invite on argv, a mangled invite, and a sign-in by the wrong person.
func TestPeopleRefusals(t *testing.T) {
	h := newHarness(t)
	if code, _, errs := h.people("list"); code != 1 || !strings.Contains(errs, "run nfltr people on the machine that holds the root and the issuer") {
		t.Fatalf("list with no issuer: %d %s", code, errs)
	}
	h, relay, _, _ := approveSetup(t)
	_ = relay
	if code, _, errs := h.people("invite", "ana@example.com"); code != 1 || !strings.Contains(errs, "nfltr org sso add") {
		t.Fatalf("invite with no sign-in rule: %d %s", code, errs)
	}
	for _, args := range [][]string{{"invite"}, {"invite", "ana"}, {"set", "ana@example.com", "owner"}, {"set", "ana@example.com"}, {"remove"}, {"frob"}} {
		if code, _, _ := h.people(args...); code != 2 {
			t.Errorf("%q: exit %d, want a usage refusal", args, code)
		}
	}

	h, _ = peopleSetup(t, "mallory@example.com")
	_, invite, _ := h.people("invite", "ana@example.com")
	d := h.device(t)
	if code, out, errs := join(d, "", strings.TrimSpace(invite)); code != 2 || !strings.Contains(errs, "never an argument") || strings.Contains(out+errs, "nfltr-org-invite-v1.") {
		t.Fatalf("the invite on argv: %d %q %s", code, out, errs)
	}
	if code, _, errs := join(d, "invite nfltr-org-invite-v1.x root sha256:x", "--invite-file", "-"); code != 1 || !strings.Contains(errs, "paste the whole text you were sent") {
		t.Fatalf("a mangled invite: %d %s", code, errs)
	}
	if code, _, errs := join(d, ""); code != 1 || !strings.Contains(errs, "no terminal in tests") {
		t.Fatalf("join with no terminal: %d %s", code, errs)
	}
	if code, _, errs := join(d, invite, "--invite-file", "-"); code != 1 || !strings.Contains(errs, "the invite is for ana@example.com, not mallory@example.com") || !strings.Contains(errs, "sign in with the account the invite is for") {
		t.Fatalf("a sign-in by another person: %d %s", code, errs)
	}
}

func TestParseInviteBundle(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	org, err := orgpki.OrgID(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	invite, _, err := orgpki.NewInvite(org)
	if err != nil {
		t.Fatal(err)
	}
	b := inviteBundle{Invite: invite, Root: "sha256:r", Recovery: "sha256:c", Rule: "idp", IdP: "https://idp.example", Client: "c1"}
	text := formatInvite(b)
	for _, in := range []string{text, strings.ReplaceAll(text, " root", "\nroot"), "  " + text + "\n\n"} {
		if got, err := parseInviteBundle([]byte(in)); err != nil || got != b {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	for _, in := range []string{"", b.Invite, text + " extra", text + " root sha256:x", strings.Replace(text, "client c1", "clients c1", 1), strings.Replace(text, b.Invite, "nfltr-org-invite-v1.bad", 1)} {
		if _, err := parseInviteBundle([]byte(in)); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
}

// nfltr org sso: the issuer's sign-in rules; a rule's groups must be the
// issuer's; a log holding a rule still reads its pins for the root's
// commands (ReadPins once panicked on one).
func TestOrgSSORules(t *testing.T) {
	h := newHarness(t)
	h.ok("init", "--groups", "web", "--recovery-out", filepath.Join(h.tmp, "rec.key"))
	if out := h.ok("sso", "list"); !strings.Contains(out, "no sign-in rule") {
		t.Fatalf("list before any rule: %q", out)
	}
	if code, _, errs := h.run("", "sso", "add", "--id", "g", "--issuer", "https://idp.example", "--client-id", "c", "--groups", "ops"); code != 1 || !strings.Contains(errs, "not all in the issuer's policy") {
		t.Fatalf("a rule outside the issuer's groups: %d %s", code, errs)
	}
	if code, _, _ := h.run("", "sso", "add", "--id", "g"); code != 2 {
		t.Fatalf("sso add without --issuer: exit %d, want 2", code)
	}
	h.ok("sso", "add", "--id", "g", "--issuer", "https://idp.example", "--client-id", "c1,c2", "--groups", "web")
	if out := h.ok("sso", "list"); !strings.Contains(out, "g  issuer https://idp.example  clients c1,c2  app nfltr  groups web") {
		t.Fatalf("list: %q", out)
	}
	h.setNow(h.clock().Add(time.Hour))
	h.ok("issuer", "renew") // reads the log's pins with the rule in it
	h.ok("sso", "remove", "g")
	if code, _, errs := h.run("", "sso", "remove", "g"); code != 1 || !strings.Contains(errs, `no sign-in rule "g"`) {
		t.Fatalf("removing it again: %d %s", code, errs)
	}
}

// people invite --sign-in <IdP URL> adds the sign-in rule
// when the issuer has none for that IdP, so no separate nfltr org sso add:
// the invited person joins by it in --group; a second invite at the same
// IdP takes the rule as it is; a new IdP without --client-id is refused.
func TestInviteSignInURLAddsTheRule(t *testing.T) {
	h, _, _, _ := approveSetup(t)
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	idp.Now = func() time.Time { return h.clock() }
	if code, _, errs := h.people("invite", "ana@example.com", "--sign-in", idp.URL); code != 2 || !strings.Contains(errs, "--client-id") {
		t.Fatalf("a new IdP without --client-id: %d %s", code, errs)
	}
	code, invite, errs := h.people("invite", "ana@example.com", "--sign-in", idp.URL, "--client-id", "nfltr-cli", "--group", "web")
	if code != 0 || !strings.HasPrefix(invite, "invite nfltr-org-invite-v1.") {
		t.Fatalf("invite: %d %q %s", code, invite, errs)
	}
	host := strings.NewReplacer(".", "-", ":", "-").Replace(strings.TrimPrefix(idp.URL, "http://"))
	if out := h.ok("sso", "list"); !strings.Contains(out, host+"  issuer "+idp.URL+"  clients nfltr-cli  app nfltr  groups web") {
		t.Fatalf("sso list: %q", out)
	}
	d := h.device(t)
	if code, out, errs := join(d, invite, "--invite-file", "-"); code != 0 || !strings.Contains(out, "ana@example.com (nfltr-1)") {
		t.Fatalf("join: %d %q %s", code, out, errs)
	}
	if code, _, errs := h.people("invite", "bob@example.com", "--sign-in", idp.URL); code != 0 {
		t.Fatalf("a second invite at the same IdP: %d %s", code, errs)
	}
	if out := h.ok("sso", "list"); strings.Count(out, "issuer ") != 1 {
		t.Fatalf("a second rule for the same IdP: %q", out)
	}
}
