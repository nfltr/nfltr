// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgpki"
	"github.com/nfltr/nfltr/relay/org/relayname"
)

// fakeRelay is a relay account's people API: it lists machines once, then
// none (the relay took the issuer's status), and keeps each POST's body.
type fakeRelay struct {
	name     string // what the connection to it proved; "" relay.example.com
	account  string // the account it says is this machine's; "" admin
	machines []personMachine
	posts    map[string][]byte
	nposts   int
	postErr  error // a POST's answer (nil: done)
	failFor  int   // with postErr: only the first failFor POSTs fail (0: all)
}

func (f *fakeRelay) RelayName() (string, error) { return cmp.Or(f.name, "relay.example.com"), nil }

func (f *fakeRelay) Do(method, path string, body, out any) error {
	if method == http.MethodPost {
		b, _ := json.Marshal(body)
		if f.posts == nil {
			f.posts = map[string][]byte{}
		}
		f.posts[path] = b
		f.nposts++
		if f.failFor > 0 && f.nposts > f.failFor {
			return nil
		}
		return f.postErr
	}
	var v any = map[string]string{"account": cmp.Or(f.account, "admin")}
	if path == orgPersonPath {
		v = map[string]any{"machines": f.machines}
		f.machines = nil
	}
	b, _ := json.Marshal(v)
	return json.Unmarshal(b, out)
}

// The client's routes are the relay's: the golden values
// below are nfltr-relay's accountswire (its TestOrgBindWireGolden asserts
// the same ones), and the bind it signs is one the relay's check
// (orgpeople.CheckBind) accepts: a self-signed root that signed
// sha256(relayname.BindMessage) with its key.
func TestRelayLinkWireParity(t *testing.T) {
	if orgBindPath != "/api/v1/dashboard/machines/org" || orgPersonPath != "/api/v1/dashboard/machines/org/person" {
		t.Fatal("the client's routes are not the relay's")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	orgID, err := orgpki.OrgID(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	root, err := orgpki.NewRoot(key, orgID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRelay{}
	if acct, err := bindToRelay(f, orgID, root.Raw, key); err != nil || acct != "admin" {
		t.Fatalf("bind: %q %v", acct, err)
	}
	var req struct {
		Root, Sig []byte
		Relay     string
	}
	if err := json.Unmarshal(f.posts[orgBindPath], &req); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(req.Root)
	if err != nil || cert.CheckSignatureFrom(cert) != nil {
		t.Fatalf("the bind's root is not a self-signed certificate: %v", err)
	}
	pub, _ := cert.PublicKey.(*ecdsa.PublicKey)
	sum := sha256.Sum256([]byte("nfltr-relay-org-bind-v2\x00relay.example.com\x00" + orgID + "\x00admin"))
	if pub == nil || req.Relay != "relay.example.com" || !ecdsa.VerifyASN1(pub, sum[:], req.Sig) {
		t.Fatal("the relay refuses the bind: not the root's signature over the account")
	}
}

// What a relay from before the name was signed answers is said as that,
// with what to do; another refusal stays as it is.
func TestOlderRelaySaysToUpdateIt(t *testing.T) {
	t.Parallel()
	for _, refusal := range []string{ // v2.1.154's words
		"HTTP 400: bad_org_bind: not the root's signature over this account",
		"org_refused: the organisation does not vouch for this machine: the proof is not the certificate key's over this request",
	} {
		if err := olderRelay(errors.New(refusal)); !strings.Contains(err.Error(), "older than this nfltr") || !strings.Contains(err.Error(), "nfltr update") || !strings.Contains(err.Error(), refusal) {
			t.Errorf("%q is said as %q", refusal, err)
		}
	}
	other := errors.New("bad_org_bind: the root did not sign this account at this relay")
	if err := olderRelay(other); err != other {
		t.Errorf("another refusal became %q", err)
	}
	if err := olderRelay(nil); err != nil {
		t.Errorf("no refusal became %q", err)
	}
}

// A hostile relay says its account and this machine's id are somebody's at
// another relay: what the root and the person's key sign names the relay the
// client connected to, so the other relay refuses both.
func TestHostileRelayGetsNoSignatureForAnotherRelay(t *testing.T) {
	t.Parallel()
	const hostile, victim = "hostile.example.net", "relay.example.com"
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	orgID, err := orgpki.OrgID(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	root, err := orgpki.NewRoot(key, orgID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRelay{name: hostile, account: "mallory@" + victim}
	if _, err := bindToRelay(f, orgID, root.Raw, key); err != nil {
		t.Fatal(err)
	}
	var bind struct {
		Relay string
		Sig   []byte
	}
	if err := json.Unmarshal(f.posts[orgBindPath], &bind); err != nil {
		t.Fatal(err)
	}
	signed := func(relay string) bool {
		sum := sha256.Sum256(relayname.BindMessage(relay, orgID, f.account))
		return ecdsa.VerifyASN1(&key.PublicKey, sum[:], bind.Sig)
	}
	if bind.Relay != hostile || !signed(hostile) || signed(victim) {
		t.Errorf("the bind names %q; signed for the victim's relay: %v", bind.Relay, signed(victim))
	}
	pub, person, _ := ed25519.GenerateKey(rand.Reader)
	if err := linkToRelay(f, orgID, "m-mallory", root, root, person); err != nil {
		t.Fatal(err)
	}
	var link struct {
		Org struct {
			Relay string
			Proof []byte
		}
	}
	if err := json.Unmarshal(f.posts[orgPersonPath], &link); err != nil {
		t.Fatal(err)
	}
	if link.Org.Relay != hostile || !ed25519.Verify(pub, relayname.LinkMessage(hostile, orgID, "m-mallory"), link.Org.Proof) ||
		ed25519.Verify(pub, relayname.LinkMessage(victim, orgID, "m-mallory"), link.Org.Proof) {
		t.Errorf("the link names %q, or is signed for the victim's relay", link.Org.Relay)
	}
}

// An organisation whose bind the relay refused (either side too old) is
// bound by nfltr org init run again, which the refusal names, and by
// nothing else; a bound one asks the root nothing.
func TestInitAgainBindsAnUnboundOrganisation(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	relay := &bindOnce{refuse: errors.New("HTTP 400: bad_org_bind: relay_name: this nfltr is too old")}
	h.env.relay = func() (relayAPI, error) { return relay, nil }
	rec := filepath.Join(h.tmp, "recovery.key")
	code, _, errs := h.run("", "init", "--recovery-out", rec)
	if code != 0 || !strings.Contains(errs, "is not bound to a relay account") || !strings.Contains(errs, "Next: nfltr org init again") {
		t.Fatalf("init, the bind refused: exit %d\n%s", code, errs)
	}
	relay.refuse = nil
	code, out, errs := h.run("", "init", "--recovery-out", rec)
	if code != 0 || relay.org == "" || !strings.Contains(out, "bound to account admin") {
		t.Fatalf("init again: exit %d, bound %q\n%s%s", code, relay.org, out, errs)
	}
	opens := len(h.keys.summaries)
	if code, out, errs = h.run("", "init", "--recovery-out", rec); code != 0 || relay.binds != 2 || len(h.keys.summaries) != opens {
		t.Fatalf("init of a bound organisation: exit %d, %d binds, %d root prompts\n%s%s", code, relay.binds, len(h.keys.summaries)-opens, out, errs)
	}
}

// bindOnce is a relay account that binds an organisation unless it refuses.
type bindOnce struct {
	refuse error
	org    string
	binds  int
}

func (*bindOnce) RelayName() (string, error) { return "relay.example.com", nil }

func (b *bindOnce) Do(method, path string, body, out any) error {
	switch {
	case path != orgBindPath:
		return errors.New("not asked in this test: " + path)
	case method == http.MethodPost:
		b.binds++
		if b.refuse == nil {
			b.org = "o-bound"
		}
		return b.refuse
	}
	raw, _ := json.Marshal(map[string]string{"account": "admin", "org_id": b.org})
	return json.Unmarshal(raw, out)
}
