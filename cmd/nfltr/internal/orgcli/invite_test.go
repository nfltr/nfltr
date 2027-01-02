// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

var inviteCode = regexp.MustCompile(invitePrefix + `[A-Za-z0-9_.-]+`)

// nfltr access invite on the root's machine: one code carrying the
// organisation, the machine and service, the approver (the owner) and an
// end, signed by the root; the owner is named approver of the service with
// the same passphrase; a second invite signs no new rules.
func TestAccessInvite(t *testing.T) {
	h, _ := grantSetup(t)
	h.env.services = func(_ context.Context, machine string) ([]string, error) {
		if machine != "web-1" {
			t.Errorf("asked what %s serves", machine)
		}
		return []string{"ssh", "web"}, nil
	}
	out := h.accessOK("invite", "web-1/web", "--for", "2h")
	code := inviteCode.FindString(out)
	if code == "" || !strings.Contains(out, "nfltr access request "+code) {
		t.Fatalf("invite printed no code and command:\n%s", out)
	}
	inv, err := parseInvite(code, h.clock())
	if err != nil {
		t.Fatal(err)
	}
	org := heldPolicy(t, h).OrgID
	want := invite{Org: org, Where: "machine:web-1", Service: "web", Approver: ownerPerson(org)}
	if inv.Org != want.Org || inv.Where != want.Where || inv.Service != want.Service || inv.Approver != want.Approver {
		t.Fatalf("invite %+v, want %+v", inv, want)
	}
	if end := time.Unix(inv.Until, 0); end.Sub(h.clock()) != 2*time.Hour {
		t.Fatalf("invite ends %s, want 2h after %s", end, h.clock())
	}
	p := heldPolicy(t, h)
	if !slices.ContainsFunc(p.Approvers, func(a orgid.Approver) bool {
		return a.Where == "machine:web-1" && a.Service == "web" && slices.Equal(a.People, []string{ownerPerson(org)})
	}) {
		t.Fatalf("the owner is not named approver of web-1/web: %+v", p.Approvers)
	}
	waitFor(t, "the status carries the rules", func() bool {
		v, err := readAccess(t.Context(), h.env)
		return err == nil && v.policy.Number == p.Number
	})
	h.accessOK("invite", "web-1/web")
	if n := heldPolicy(t, h).Number; n != p.Number {
		t.Fatalf("a second invite signed rules %d (had %d)", n, p.Number)
	}
	// An approver the rules do not name for the service is refused.
	if code, _, errs := h.access("invite", "web-1/web", "--approver", "eve@example.com"); code == 0 || !strings.Contains(errs, "nfltr access approvers") {
		t.Fatalf("invite naming another approver: code %d, %s", code, errs)
	}
	// --approver names that person for a service with no approvers.
	h.accessOK("invite", "web-1/db", "--approver", "eve@example.com")
	if !slices.ContainsFunc(heldPolicy(t, h).Approvers, func(a orgid.Approver) bool {
		return a.Where == "machine:web-1" && a.Service == "db" && slices.Equal(a.People, []string{"eve@example.com"})
	}) {
		t.Fatalf("invite --approver named no approver of web-1/db: %+v", heldPolicy(t, h).Approvers)
	}
	// A group is no place of a vendor's request.
	if code, _, _ := h.access("invite", "group:web/web"); code == 0 {
		t.Fatal("invite for a group succeeded")
	}
}

// After a root rotation no other organisation can follow the root, so
// access invite refuses before the passphrase, naming nfltr people invite:
// it printed a code every vendor's machine then refused.
func TestAccessInviteRefusedAfterRotation(t *testing.T) {
	t.Parallel()
	h, _ := grantSetup(t)
	rec := bothKeys(t, filepath.Join(h.tmp, "rec.key"))
	h.setNow(h.clock().Add(time.Hour))
	if code, _, errs := h.run(rec, "rotate", "--recovery-key-file", "-"); code != 0 {
		t.Fatalf("rotate: exit %d %s", code, errs)
	}
	var code int
	var out, errs string
	waitFor(t, "the invite reads the rotated root", func() bool {
		code, out, errs = h.access("invite", "web-1/web")
		return strings.Contains(errs, "rotated")
	})
	if code != 1 || inviteCode.MatchString(out) || !strings.Contains(errs, "nfltr people invite EMAIL --allow web-1/web") || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("invite after a rotation: exit %d, want 1 naming nfltr people invite\n%s%s", code, out, errs)
	}
}

// signTestInvite is an invite signed by key, an organisation's root.
func signTestInvite(t *testing.T, key crypto.Signer, mod func(*invite)) string {
	t.Helper()
	org, err := orgpki.OrgID(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	inv := invite{Org: org, Where: "machine:web-1", Service: "web", Approver: ownerPerson(org), Until: time.Now().Add(time.Hour).Unix()}
	if mod != nil {
		mod(&inv)
	}
	code, err := signInvite(key, inv)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// A forged, expired or altered invite is refused; the vendor's request
// opens no relay mailbox for one.
// An invite for a service its machine, online, does not serve says so
// before the root signs, and is made all the same (the service may come
// later); one that is served, a machine offline and a relay that does not
// answer say nothing.
func TestInviteForAServiceNobodyServes(t *testing.T) {
	t.Parallel()
	h, _ := grantSetup(t)
	for _, c := range []struct {
		serves []string
		err    error
		warned bool
	}{{[]string{"ssh", "web"}, nil, true}, {[]string{"wbe"}, nil, false}, {nil, nil, false}, {nil, errors.New("no answer"), false}} {
		h.env.services = func(context.Context, string) ([]string, error) { return c.serves, c.err }
		code, out, errs := h.access("invite", "web-1/wbe")
		if code != 0 || !strings.Contains(out, "nfltr access request ") {
			t.Fatalf("serves %v (%v): invite: %d %q %s", c.serves, c.err, code, out, errs)
		}
		if got := strings.Contains(errs, "web-1 is online and serves no wbe (it serves ssh, web)"); got != c.warned || got != strings.Contains(errs, "Warning: ") {
			t.Errorf("serves %v (%v): warned %v, want %v:\n%s", c.serves, c.err, got, c.warned, errs)
		}
	}
}

func TestInviteRefused(t *testing.T) {
	root, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := signTestInvite(t, root, nil)
	if _, err := parseInvite(good, time.Now()); err != nil {
		t.Fatalf("a good invite: %v", err)
	}
	rootOrg, _ := orgpki.OrgID(root.Public())
	body, sig, _ := strings.Cut(strings.TrimPrefix(good, invitePrefix), ".")
	raw, _ := base64.RawURLEncoding.DecodeString(body)
	var w invite
	if err := json.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	altered := func(f func(*invite)) string {
		c := w
		f(&c)
		b, _ := json.Marshal(c)
		return invitePrefix + base64.RawURLEncoding.EncodeToString(b) + "." + sig
	}
	otherKey, _ := x509.MarshalPKIXPublicKey(other.Public())
	cases := map[string]string{
		"expired":         signTestInvite(t, root, func(i *invite) { i.Until = time.Now().Add(-time.Second).Unix() }),
		"another's key":   signTestInvite(t, other, func(i *invite) { i.Org = rootOrg }),
		"altered service": altered(func(c *invite) { c.Service = "db" }),
		"altered machine": altered(func(c *invite) { c.Where = "machine:db-1" }),
		"altered end":     altered(func(c *invite) { c.Until += 3600 }),
		"swapped key":     altered(func(c *invite) { c.Key = otherKey }),
		"truncated":       good[:len(good)-4],
		"no signature":    invitePrefix + body,
	}
	for name, code := range cases {
		if _, err := parseInvite(code, time.Now()); err == nil {
			t.Errorf("%s: invite accepted", name)
		}
		m := newHarness(t)
		m.env.mailbox = func() (orgenrol.Mailbox, error) {
			t.Errorf("%s: the request opened the relay", name)
			return nil, errors.New("no relay")
		}
		if c, _, errs := m.access("request", code); c == 0 || !strings.Contains(errs, "invite") {
			t.Errorf("%s: access request: code %d, %s", name, c, errs)
		}
	}
	m := newHarness(t)
	m.env.mailbox = func() (orgenrol.Mailbox, error) {
		t.Error("the request opened the relay")
		return nil, errors.New("no relay")
	}
	if c, _, errs := m.access("request", good, "--org", "o-other"); c != 2 || !strings.Contains(errs, "--org") {
		t.Errorf("an invite with --org: code %d, %s", c, errs)
	}
}
