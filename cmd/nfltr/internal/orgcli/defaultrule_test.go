// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// advertising makes the relay name adv as its IdP for the test (ok false:
// it names none).
func advertising(t *testing.T, adv signInAdvert, ok bool, err error) {
	t.Helper()
	was := relayAdvert
	relayAdvert = func() (signInAdvert, bool, error) { return adv, ok, err }
	t.Cleanup(func() { relayAdvert = was })
}

func (h *harness) rules() []orgpki.SignInRule {
	h.t.Helper()
	v, err := readRoot(h.env)
	if err != nil {
		h.t.Fatal(err)
	}
	return v.rules
}

// loginRule runs the login's default rule step, returning what it told the person.
func (h *harness) loginRule(first bool) string {
	var b bytes.Buffer
	e := h.env
	e.stderr = &b
	loginSignInRule(e, first)
	return b.String()
}

func jwksPin(t *testing.T, idp *idptest.IdP) [][]byte {
	t.Helper()
	r, err := http.Get(idp.URL + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	keys, err := orgpki.KeysFromJWKS(b)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// The first login's organisation of one signs the relay's IdP as its
// default sign-in rule (spec/orgidp SignRule): issuer, client id and the
// IdP's keys pinned, shown as a named security decision with how to
// replace or revoke it and the next step; nfltr people invite then needs no
// --sign-in. Again (a second login) it changes nothing.
func TestLoginSignsTheRelaysDefaultRule(t *testing.T) {
	h, _, _, _ := approveSetup(t)
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	advertising(t, signInAdvert{Issuer: idp.URL, ClientID: "nfltr"}, true, nil)
	said := h.loginRule(true)
	for _, want := range []string{"Security decision", "127.0.0.1 will vouch for who your invitees are", "never their role", "nfltr org sso remove 127-0-0-1)", "nfltr org sso add", "Next: nfltr people invite EMAIL"} {
		if !strings.Contains(said, want) {
			t.Fatalf("the login said %q, want %q", said, want)
		}
	}
	rs := h.rules()
	if len(rs) != 1 || rs[0].Issuer != idp.URL || !slices.Equal(rs[0].ClientIDs, []string{"nfltr"}) || len(rs[0].Keys) != 1 || !bytes.Equal(rs[0].Keys[0], jwksPin(t, idp)[0]) {
		t.Fatalf("rules %+v, want one at %s for client nfltr pinning its key", rs, idp.URL)
	}
	if code, _, errs := h.people("invite", "ana@example.com"); code != 0 {
		t.Fatalf("people invite with the default rule: exit %d: %s", code, errs)
	}
	if again := h.loginRule(false); again != "" || len(h.rules()) != 1 {
		t.Fatalf("a second login said %q, rules %d: want nothing changed", again, len(h.rules()))
	}
}

// A relay that names no IdP (a relay you run whose operator named none):
// no implicit default, never nfltr.xyz; the login names the command that
// adds your own, and only at the organisation's first login.
func TestLoginRelayNamesNoIdPNoRule(t *testing.T) {
	h, _, _, _ := approveSetup(t)
	advertising(t, signInAdvert{}, false, nil)
	if said := h.loginRule(true); !strings.Contains(said, "names no IdP") || !strings.Contains(said, "nfltr org sso add --id ID --issuer URL --client-id ID --groups all") {
		t.Fatalf("the login said %q, want the command that names your IdP", said)
	}
	if said := h.loginRule(false); said != "" {
		t.Fatalf("a later login said %q, want nothing", said)
	}
	if len(h.rules()) != 0 {
		t.Fatalf("rules %+v, want none", h.rules())
	}
}

// An IdP that cannot be pinned (unreachable, or its discovery names
// another issuer) signs nothing; the login says why and the command that
// tries again.
func TestLoginDefaultRuleRefusals(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "https://someone-else.example", "jwks_uri": "https://someone-else.example/jwks"})
	}))
	t.Cleanup(other.Close)
	for name, adv := range map[string]signInAdvert{
		"unreachable":    {Issuer: "http://127.0.0.1:1", ClientID: "nfltr"},
		"another issuer": {Issuer: other.URL, ClientID: "nfltr"},
		"not https":      {Issuer: "http://idp.example.com", ClientID: "nfltr"},
		"no client":      {Issuer: other.URL},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, _, _ := approveSetup(t)
			advertising(t, adv, true, nil)
			said := h.loginRule(true)
			if !strings.Contains(said, "Signed no sign-in rule") || !strings.Contains(said, "nfltr login") || !strings.Contains(said, "nfltr org sso add") {
				t.Fatalf("the login said %q, want the refusal and the commands that fix it", said)
			}
			if len(h.rules()) != 0 {
				t.Fatalf("rules %+v, want none", h.rules())
			}
		})
	}
}

// nfltr org init (which the first login runs) signs the relay's named IdP
// as the organisation's default sign-in rule, so its first invite needs no
// --sign-in; without a relay login it says nothing of it.
func TestOrgInitSignsTheRelaysDefaultRule(t *testing.T) {
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	advertising(t, signInAdvert{Issuer: idp.URL, ClientID: "nfltr"}, true, nil)
	h := newHarness(t)
	h.initRoot()
	if rs := h.rules(); len(rs) != 1 || rs[0].Issuer != idp.URL || len(rs[0].Keys) != 1 {
		t.Fatalf("rules after init %+v, want the relay's IdP pinned", rs)
	}
	advertising(t, signInAdvert{}, false, errNoRelayLogin)
	h2 := newHarness(t)
	h2.initRoot()
	if said := h2.loginRule(true); said != "" || len(h2.rules()) != 0 {
		t.Fatalf("no relay login: said %q, rules %d; want nothing", said, len(h2.rules()))
	}
}

// rotatingIdP is an IdP whose published key set the test changes: its
// discovery names its issuer and key set URL.
type rotatingIdP struct {
	*httptest.Server
	keys []*ecdsa.PrivateKey
}

func newRotatingIdP(t *testing.T, keys ...*ecdsa.PrivateKey) *rotatingIdP {
	t.Helper()
	p := &rotatingIdP{keys: keys}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": p.URL, "jwks_uri": p.URL + "/jwks"})
		case "/jwks":
			_, _ = w.Write(jwksOf(t, p.keys...))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

// jwksOf is a key set (RFC 7517) publishing keys.
func jwksOf(t *testing.T, keys ...*ecdsa.PrivateKey) []byte {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	var set []map[string]string
	for _, k := range keys {
		b, err := k.PublicKey.Bytes() // 0x04 || X || Y
		if err != nil {
			t.Fatal(err)
		}
		set = append(set, map[string]string{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "x": enc(b[1:33]), "y": enc(b[33:])})
	}
	return must(json.Marshal(map[string]any{"keys": set}))
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// nfltr org sso pin re-pins a rule to the keys its IdP publishes now (after
// the IdP rotated past the pin, a sign-in refused names it): the same keys
// sign nothing, new ones are signed as a named security decision with the
// next step; an unknown or unpinned rule and an IdP that does not answer
// are refused naming what to run, the rule unchanged.
func TestSSOPinRepinsTheRule(t *testing.T) {
	h, _, _, _ := approveSetup(t)
	k1, k2, k3 := p256(t), p256(t), p256(t)
	idp := newRotatingIdP(t, k1, k2)
	advertising(t, signInAdvert{Issuer: idp.URL, ClientID: "nfltr"}, true, nil)
	h.loginRule(true)
	rs := h.rules()
	if len(rs) != 1 || len(rs[0].Keys) != 2 {
		t.Fatalf("rules %+v: want one pinning the current and the next key", rs)
	}
	id := rs[0].ID

	if code, out, errs := h.run("", "sso", "pin", id); code != 0 || !strings.Contains(out, "already pins the 2 keys") || !strings.Contains(out, "nothing was signed") {
		t.Fatalf("pin with the same keys: exit %d %q %q, want nothing signed", code, out, errs)
	}

	idp.keys = []*ecdsa.PrivateKey{k2, k3} // the IdP rotated: k2 signs, k3 is next
	code, out, errs := h.run("", "sso", "pin", id)
	if code != 0 || !strings.Contains(out, "Security decision: sign-in rule "+id+" now pins the 2 keys") || !strings.Contains(out, "Next: ") {
		t.Fatalf("pin after a rotation: exit %d %q %q", code, out, errs)
	}
	want, err := orgpki.KeysFromJWKS(jwksOf(t, k2, k3))
	if err != nil {
		t.Fatal(err)
	}
	if got := h.rules(); len(got) != 1 || !slices.EqualFunc(got[0].Keys, want, bytes.Equal) {
		t.Fatalf("after the re-pin the rule pins %d keys, want the IdP's two now", len(got[0].Keys))
	}

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"sso", "pin"}, "usage: nfltr org sso pin ID"},
		{[]string{"sso", "pin", "nope"}, "nfltr org sso list"},
	} {
		if code, _, errs := h.run("", c.args...); code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%v: exit %d %q, want refused naming %q", c.args, code, errs, c.want)
		}
	}
	idp.Close()
	if code, _, errs := h.run("", "sso", "pin", id); code == 0 || !strings.Contains(errs, "run nfltr org sso pin "+id+" again") || !strings.Contains(errs, "nothing was signed") {
		t.Errorf("an IdP that does not answer: exit %d %q, want refused naming the re-run", code, errs)
	}
	if got := h.rules(); !slices.EqualFunc(got[0].Keys, want, bytes.Equal) {
		t.Error("a refused re-pin changed the rule")
	}
	r := got0(h)
	r.ID, r.Keys = "unpinned", nil
	if err := withIssuer(h.env, func(iss *orgpki.Issuer) error { return iss.AddSignInRule(r, h.clock()) }); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := h.run("", "sso", "pin", "unpinned"); code == 0 || !strings.Contains(errs, "pins no key") {
		t.Errorf("an unpinned rule: exit %d %q, want refused", code, errs)
	}
}

func got0(h *harness) orgpki.SignInRule { return h.rules()[0] }
