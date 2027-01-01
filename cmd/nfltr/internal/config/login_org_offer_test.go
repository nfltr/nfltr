// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
)

// The first login's organisation of one: an interactive login on a
// machine in no organisation, for an account that holds none, makes one
// here with no question (nfltr org init asks its passphrase); an account
// that holds one gets nfltr join instead; a relay that cannot say, a
// non-interactive login, --no-org and --oidc-token make none and print
// one line on how to make it later; a machine in an organisation is not
// told anything.
func TestFirstLoginMakesAnOrganisationOfOne(t *testing.T) {
	inits := 0
	var rules []bool // loginSignInRule's first, by call
	init, acct, rule := loginOrgInit, loginAccountOrg, loginSignInRule
	loginOrgInit = func() int { inits++; return 0 }
	loginSignInRule = func(_ io.Writer, first bool) { rules = append(rules, first) }
	t.Cleanup(func() { loginOrgInit, loginAccountOrg, loginSignInRule = init, acct, rule })
	for _, c := range []struct {
		name     string
		make     bool
		account  string
		acctErr  error
		inOrg    bool
		wantInit bool
		wantRule []bool
		want     string
	}{
		{name: "an account with none", make: true, wantInit: true, want: "Making your organisation of one"},
		{name: "an account with one", make: true, account: "o-ops", want: "Your account has organisation o-ops"},
		{name: "a relay that cannot say", make: true, acctErr: errors.New("an older relay"), want: "Make one later with nfltr org init (its root"},
		{name: "not asked to make one", want: "Make one later with nfltr org init (its root"},
		{name: "in an organisation", make: true, inOrg: true, wantRule: []bool{false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			inits, rules = 0, nil
			loginAccountOrg = func() (string, error) { return c.account, c.acctErr }
			machinetest.EnrolledGuard(t)
			if c.inOrg {
				orgclitest.WriteOrg(t, filepath.Join(filepath.Dir(machinecli.CertPath()), "org"), "ops")
			}
			var errb bytes.Buffer
			if rc := offerOrg(c.make, &errb); rc != 0 {
				t.Fatalf("exit %d", rc)
			}
			if (inits == 1) != c.wantInit {
				t.Fatalf("org init runs %d, want one: %v\n%s", inits, c.wantInit, errb.String())
			}
			if !slices.Equal(rules, c.wantRule) {
				t.Fatalf("default sign-in rule runs %v, want %v", rules, c.wantRule)
			}
			if strings.Contains(errb.String(), "[y/N]") {
				t.Fatalf("asked:\n%s", errb.String())
			}
			if c.want == "" && errb.Len() != 0 || !strings.Contains(errb.String(), c.want) {
				t.Fatalf("said %q, want %q", errb.String(), c.want)
			}
		})
	}
}

// nfltr login offers an organisation after the machine's first
// enrolment only, and a non-interactive one makes none.
func TestConfigLoginOffersOnTheFirstEnrolmentOnly(t *testing.T) {
	configTestSetup(t)
	t.Setenv("NFLTR_SERVER", "relay.test:443")
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	orig, origURL, origInter, origInit := loginOpenBrowser, loginSignupURL, loginInteractive, loginOrgInit
	loginOpenBrowser, loginSignupURL = certCallback(t, true), "https://relay.test/cli-signup"
	loginInteractive = func() bool { return false }
	loginOrgInit = func() int { t.Fatal("a non-interactive login made an organisation"); return 1 }
	t.Cleanup(func() {
		loginOpenBrowser, loginSignupURL, loginInteractive, loginOrgInit = orig, origURL, origInter, origInit
	})
	const later = "This machine is in no organisation. Make one later"
	if _, stderr, rc := captureConfigCmd(t, []string{"login", "--timeout", "10s"}); rc != 0 || !strings.Contains(stderr, later) {
		t.Fatalf("first login: rc %d\n%s", rc, stderr)
	}
	if _, stderr, rc := captureConfigCmd(t, []string{"login", "--timeout", "10s", "--replace"}); rc != 0 || strings.Contains(stderr, later) {
		t.Fatalf("second login: rc %d\n%s", rc, stderr)
	}
}

// An interactive first nfltr login makes the organisation of one (exit
// 0 when it did); --no-org makes none and says how to make it later.
func TestConfigLoginMakesAnOrganisationOfOne(t *testing.T) {
	t.Setenv("NFLTR_SERVER", "relay.test:443")
	orig, origURL, origInter, origInit, origAcct := loginOpenBrowser, loginSignupURL, loginInteractive, loginOrgInit, loginAccountOrg
	t.Cleanup(func() {
		loginOpenBrowser, loginSignupURL, loginInteractive, loginOrgInit, loginAccountOrg = orig, origURL, origInter, origInit, origAcct
		machinecli.Forget()
	})
	loginOpenBrowser, loginSignupURL = certCallback(t, true), "https://relay.test/cli-signup"
	loginInteractive = func() bool { return true }
	loginAccountOrg = func() (string, error) { return "", nil }
	for _, c := range []struct {
		args     []string
		wantInit bool
	}{
		{args: []string{"login", "--timeout", "10s"}, wantInit: true},
		{args: []string{"login", "--timeout", "10s", "--no-org"}},
	} {
		configTestSetup(t)
		machinecli.Forget()
		inits := 0
		loginOrgInit = func() int { inits++; return 0 }
		_, stderr, rc := captureConfigCmd(t, c.args)
		if rc != 0 || (inits == 1) != c.wantInit || c.wantInit == strings.Contains(stderr, "Make one later") {
			t.Fatalf("%q: rc %d, %d inits\n%s", c.args, rc, inits, stderr)
		}
	}
}
