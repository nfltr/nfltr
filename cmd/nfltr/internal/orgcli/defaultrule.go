// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// An organisation of one's default sign-in rule (spec/orgidp in
// github.com/nfltr/nfltr/relay): the relay's operator may name an OIDC provider
// for the people its organisations invite (nfltr.xyz names its accounts
// service); at the first login that makes an organisation, the root signs
// one rule for it, the IdP's signing keys pinned, shown as a security
// decision the owner can replace or revoke. A relay that names none gets
// no rule: never an implicit nfltr.xyz.

// signInAdvertPath is the relay's named IdP (nfltr-relay serves it only when
// its operator names one).
const signInAdvertPath = "/.well-known/nfltr-sign-in"

type signInAdvert struct {
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
}

// errNoRelayLogin: this machine has no relay login to ask (nfltr org init
// before nfltr login): nothing to say, a later nfltr login asks.
var errNoRelayLogin = errors.New("no relay login")

// relayAdvert is this machine's relay's named IdP; ok false when it names
// none. Tests replace it.
var relayAdvert = func() (signInAdvert, bool, error) {
	var a signInAdvert
	c, err := fleetapi.New(os.Getenv)
	if err != nil {
		return a, false, errNoRelayLogin
	}
	if err := c.Do(http.MethodGet, signInAdvertPath, nil, &a); err != nil {
		if se, ok := errors.AsType[fleetapi.StatusError](err); ok && se.Status == http.StatusNotFound {
			return a, false, nil
		}
		return a, false, err
	}
	return a, true, nil
}

// LoginSignInRule is the default sign-in rule on the root's machine, signed
// by nfltr org init (first) and, while the organisation has none, by a
// later nfltr login. It never fails either: it says what it signed, or why
// not and the command that fixes it.
func LoginSignInRule(stderr io.Writer, first bool) {
	e := defaultEnv()
	e.stderr = stderr
	loginSignInRule(e, first)
}

func loginSignInRule(e env, first bool) {
	if !orgissuer.Exists(e.dir) {
		return
	}
	if v, err := readRoot(e); err != nil || len(v.rules) > 0 {
		return
	}
	own := fmt.Sprintf("nfltr org sso add --id ID --issuer URL --client-id ID --groups %s", defaultGroup)
	adv, ok, err := relayAdvert()
	if errors.Is(err, errNoRelayLogin) {
		return
	}
	var r orgpki.SignInRule
	if err == nil && ok {
		if r, err = pinnedRule(adv); err == nil {
			err = withIssuer(e, func(iss *orgpki.Issuer) error {
				if !slices.Contains(iss.Groups(), defaultGroup) { // a policy without all: the person's machines join the policy's groups
					r.Groups = iss.Groups()
				}
				return iss.AddSignInRule(r, e.now())
			})
		}
	}
	switch {
	case err != nil:
		fmt.Fprintf(e.stderr, "Signed no sign-in rule (%v), so people you invite cannot sign in yet: run nfltr login again to sign your relay's, or name your own IdP: %s\n", err, own)
	case !ok:
		if first {
			fmt.Fprintf(e.stderr, "This relay names no IdP for the people you invite, so name yours (their sign-in): %s\n", own)
		}
	default:
		host := hostOf(r.Issuer)
		fmt.Fprintf(e.stderr, "Security decision: sign-in rule %s. %s will vouch for who your invitees are: their verified email address and account, never their role or membership (this organisation decides those). Its signing key is pinned in the rule. Replace it with your own IdP (%s, then nfltr org sso remove %s) or revoke it (nfltr org sso remove %s).\nNext: nfltr people invite EMAIL\n", r.ID, host, own, r.ID, r.ID)
	}
}

// pinnedRule is the rule for adv: its IdP's discovery must name the same
// issuer, its key set gives the pin.
func pinnedRule(adv signInAdvert) (orgpki.SignInRule, error) {
	if adv.ClientID == "" {
		return orgpki.SignInRule{}, fmt.Errorf("the relay names IdP %q with no client id", adv.Issuer)
	}
	hc := idpClient()
	jwks, err := idpDiscovery(hc, adv.Issuer)
	if err != nil {
		return orgpki.SignInRule{}, err
	}
	if !sameOrigin(adv.Issuer, jwks) { // the relay named the IdP and nobody was asked: it aims this machine at no other host
		return orgpki.SignInRule{}, fmt.Errorf("the IdP %s, which the relay names, keeps its keys on another host (%q)", adv.Issuer, jwks)
	}
	keys, err := idpKeys(hc, adv.Issuer, jwks)
	if err != nil {
		return orgpki.SignInRule{}, err
	}
	return orgpki.SignInRule{ID: ruleID(hostOf(adv.Issuer)), Issuer: adv.Issuer, ClientIDs: []string{adv.ClientID}, App: "nfltr", Groups: []string{defaultGroup}, Keys: keys}, nil
}

// idpClient fetches an IdP's discovery and key set, from the addresses
// they are at: it follows no redirect to a host an answer names.
func idpClient() *http.Client { return relaytrust.Client(&http.Client{Timeout: 15 * time.Second}) }

// sameOrigin reports whether two URLs are of one scheme, host and port.
func sameOrigin(a, b string) bool {
	x, err := url.Parse(a)
	y, err2 := url.Parse(b)
	return err == nil && err2 == nil && x.Scheme == y.Scheme && x.Host == y.Host
}

// idpKeys is the pin of the key set at jwksURI, as issuer's discovery names
// it: every key it publishes (the IdP's current one and the next, ahead of
// a rotation). An issuer not on this machine names no key set on it.
func idpKeys(hc *http.Client, issuer, jwksURI string) ([][]byte, error) {
	if err := idpURL(jwksURI); err != nil {
		return nil, err
	}
	if onLoopback(jwksURI) && !onLoopback(issuer) {
		return nil, fmt.Errorf("the IdP %s names a key set on this machine (%q)", issuer, jwksURI)
	}
	var raw json.RawMessage
	if err := getJSON(hc, jwksURI, &raw); err != nil {
		return nil, err
	}
	return orgpki.KeysFromJWKS(raw)
}

// idpDiscovery is issuer's key set URL; its discovery must name issuer.
func idpDiscovery(hc *http.Client, issuer string) (string, error) {
	if err := idpURL(issuer); err != nil {
		return "", err
	}
	var d struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getJSON(hc, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &d); err != nil {
		return "", err
	}
	if d.Issuer != issuer {
		return "", fmt.Errorf("the IdP at %s says it is %q", issuer, d.Issuer)
	}
	return d.JWKSURI, nil
}

// idpURL refuses an IdP URL a pin cannot trust: https, or http on loopback only.
func idpURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return fmt.Errorf("the IdP %q is not a URL", s)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !onLoopback(s)) {
		return fmt.Errorf("the IdP %s is not https", s)
	}
	return nil
}

// onLoopback reports whether URL s names this machine.
func onLoopback(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return strings.EqualFold(u.Hostname(), "localhost") || (ip != nil && ip.IsLoopback())
}

func getJSON(hc *http.Client, u string, out any) error {
	resp, err := hc.Get(u) // #nosec G107 -- the IdP the relay names, https (idpURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func hostOf(issuer string) string {
	u, _ := url.Parse(issuer)
	return u.Hostname()
}

// ruleID is a rule's id for an IdP host: a DNS label.
func ruleID(host string) string {
	id := strings.ToLower(strings.NewReplacer(".", "-", ":", "-").Replace(host))
	return id[:min(len(id), 63)]
}
