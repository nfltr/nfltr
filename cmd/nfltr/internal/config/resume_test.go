// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/steps"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// away is a computer whose organisation is signed out, and what a login there
// does; account, org and err are the relay's word on the next session.
type away struct {
	cfg          string
	account, org string
	err          error
	browser      []string // the machine name each sign-in asked for
	service      []string // the up file of each service start
	undone       int
}

func newAway(t *testing.T) *away {
	t.Helper()
	a := &away{cfg: filepath.Dir(configTestSetup(t)), account: "ann@example.com"}
	t.Setenv("NFLTR_SERVER", "relay.test:443")
	machinecli.Forget()
	orgclitest.WriteOrg(t, orgissuer.Dir(a.cfg), "ops")
	if err := signedout.Keep(t.Context(), a.cfg, signedout.Note{Account: "ann@example.com", Relay: machinecert.RelayHost("relay.test:443"), Machine: "mac", Service: true, UpFile: "/x/up.yaml"}); err != nil {
		t.Fatal(err)
	}
	open, url, whose, undo, svc, link, acct, init := loginOpenBrowser, loginSignupURL, loginOwns, loginUndo, loginService, linkEnrolled, loginAccountOrg, loginOrgInit
	t.Cleanup(func() {
		loginOpenBrowser, loginSignupURL, loginOwns, loginUndo, loginService, linkEnrolled, loginAccountOrg, loginOrgInit = open, url, whose, undo, svc, link, acct, init
		machinecli.Forget()
	})
	signIn := certCallback(t, true)
	loginSignupURL = "https://relay.test/cli-signup"
	loginOpenBrowser = func(u string) error {
		_, name, _ := strings.Cut(u, "&name=")
		name, _, _ = strings.Cut(name, "&")
		a.browser = append(a.browser, name)
		a.err = nil // the relay takes the new session
		return signIn(u)
	}
	loginOwns = a.owns
	loginUndo = func() error {
		a.undone++
		machinecli.Forget()
		return errors.Join(os.Remove(machinecert.CertPath(a.cfg)), os.Remove(machinecert.KeyPath(a.cfg)))
	}
	loginService = func(f string, _ io.Writer) error {
		if !signedout.ServesIssuer(a.cfg) {
			t.Error("the service started before the organisation was back")
		}
		a.service = append(a.service, f)
		return nil
	}
	linkEnrolled = func(io.Writer, io.Writer) error { return nil }
	loginOrgInit = func() int { t.Error("made another organisation"); return 1 }
	return a
}

func (a *away) owns(k *signedout.Kept, _ string) (string, bool, error) {
	return a.account, a.org == k.OrgID || a.org == "" && a.account == k.Account, a.err
}

func (a *away) out() bool { k, _ := signedout.Read(a.cfg); return k != nil }

func (a *away) id(t *testing.T) string {
	t.Helper()
	k, err := signedout.Read(a.cfg)
	if err != nil || k == nil {
		t.Fatalf("%+v %v", k, err)
	}
	return k.OrgID
}

// The person it was signed out of signs in: the organisation is back where it
// was, its service runs its own file, and the relay is asked for the name the
// organisation knows this computer by.
func TestLoginGoesOnWithTheOrganisation(t *testing.T) {
	//serial: package variables and t.Setenv
	for _, held := range []bool{true, false} { // the relay names the account's organisation, or none
		a := newAway(t)
		if held {
			a.org = a.id(t)
		}
		stdout, stderr, rc := captureConfigCmd(t, []string{"login"})
		if rc != 0 || a.out() || !signedout.ServesIssuer(a.cfg) || !machinecli.HoldsCertificate() {
			t.Fatalf("rc %d, signed out %v\n%s%s", rc, a.out(), stdout, stderr)
		}
		if strings.Join(a.browser, ",") != "mac" || strings.Join(a.service, ",") != "/x/up.yaml" || !strings.Contains(stdout, "goes on, as it was") {
			t.Fatalf("browser %q, service %q\n%s", a.browser, a.service, stdout)
		}
	}
}

// Somebody else is told whose it is and the ways out, and is signed out again;
// the organisation stays as it is (SignOut.tla OnlyItsOwner).
func TestLoginOfSomebodyElseTakesNothing(t *testing.T) {
	//serial: package variables and t.Setenv
	for _, org := range []string{"", "o-theirs"} {
		a := newAway(t)
		a.account, a.org = "bob@example.com", org
		id := a.id(t)
		_, stderr, rc := captureConfigCmd(t, []string{"login"})
		if rc != 1 || a.id(t) != id || a.undone != 1 || machinecli.HoldsCertificate() || len(a.service) != 0 {
			t.Fatalf("rc %d, undone %d\n%s", rc, a.undone, stderr)
		}
		for _, want := range []string{"bob@example.com", "of ann@example.com", "Sign in as ann@example.com", "nfltr org move", "another user account"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("does not say %q:\n%s", want, stderr)
			}
		}
	}
}

// A relay that does not say whose the session is brings nothing back; the same
// command again goes on with no browser. So does one after a logout that was
// cut, and there a session the relay ended is made anew.
func TestLoginAgainAfterAStop(t *testing.T) {
	//serial: package variables and t.Setenv
	a := newAway(t)
	loginOwns = func(*signedout.Kept, string) (string, bool, error) { return "", false, errors.New("offline") }
	if _, stderr, rc := captureConfigCmd(t, []string{"login"}); rc != 1 || !a.out() || a.undone != 0 || !strings.Contains(stderr, "run nfltr login again") {
		t.Fatalf("rc %d, undone %d\n%s", rc, a.undone, stderr)
	}
	loginOwns = a.owns
	if _, stderr, rc := captureConfigCmd(t, []string{"login", "--relay", "relay.test:443", "--code-file", "spent"}); rc != 0 || a.out() || len(a.browser) != 1 {
		t.Fatalf("rc %d, browser %q\n%s", rc, a.browser, stderr)
	}
	// Signed out once more, cut after the relay ended the session.
	if err := signedout.Keep(t.Context(), a.cfg, signedout.Note{Account: "ann@example.com", Relay: machinecert.RelayHost("relay.test:443")}); err != nil {
		t.Fatal(err)
	}
	a.err = fleetapi.NewStatusError(http.StatusUnauthorized, errors.New("revoked"))
	if _, stderr, rc := captureConfigCmd(t, []string{"login"}); rc != 0 || a.out() || len(a.browser) != 2 {
		t.Fatalf("rc %d, browser %q\n%s", rc, a.browser, stderr)
	}
}

// nfltr login --json says that it is done only once the organisation is back,
// and names somebody else's by its code.
func TestLoginJSONGoesOn(t *testing.T) {
	//serial: package variables and t.Setenv
	for _, c := range []struct{ account, want string }{{"ann@example.com", ""}, {"bob@example.com", steps.OtherOwner}} {
		a := newAway(t)
		a.account = c.account
		inR, inW := io.Pipe()
		var out, errb bytes.Buffer
		rc := loginJSON("mac", false, 10*time.Second, inR, &out, &errb)
		_ = inW.Close()
		var end steps.Line
		for d := json.NewDecoder(&out); d.More(); {
			end = steps.Line{}
			if err := d.Decode(&end); err != nil {
				t.Fatal(err)
			}
		}
		if (rc == 0) != (c.want == "") || end.Error != c.want || end.Done != (c.want == "") || a.out() != (c.want != "") {
			t.Fatalf("%s: rc %d, end %+v, out %v\n%s", c.account, rc, end, a.out(), errb.String())
		}
	}
}

// No other organisation is joined beside the one that is signed out.
func TestLoginJoinsNothingBesideIt(t *testing.T) {
	//serial: package variables and t.Setenv
	a := newAway(t)
	f := filepath.Join(t.TempDir(), "invite")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, rc := captureConfigCmd(t, []string{"login", "--join", f})
	if rc != 1 || !strings.Contains(stderr, "is signed out") || len(a.browser) != 0 || !a.out() {
		t.Fatalf("rc %d\n%s", rc, stderr)
	}
}
