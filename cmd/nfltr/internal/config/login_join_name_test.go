// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
)

// nfltr login --machine NAME --join FILE joins as NAME, as nfltr join
// --machine does: with a code for several names, on a machine signed in
// already and on one that signs in first, and with a relay's own code. A
// name the code is not for is refused before the sign-in.
func TestLoginJoinKeepsTheMachineName(t *testing.T) {
	//serial: sets environment variables and package variables
	origOpen, origURL := loginOpenBrowser, loginSignupURL
	t.Cleanup(func() { loginOpenBrowser, loginSignupURL, joinLogin = origOpen, origURL, orgcli.JoinLogin })
	joined := ""
	joinLogin = func(join []byte, _, _ io.Writer) error { joined = orgcli.JoinName(join); return nil }
	_, _, code := joinCodeSetup(t)
	write := func(text []byte) string {
		p := filepath.Join(t.TempDir(), "join.code")
		if err := os.WriteFile(p, text, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	wide := write([]byte(orgcli.FormatMachineCode(orgcli.MachineCode{Join: []byte(testRoot + "\n" + testRecovery + "\ntoken nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa." + strings.Repeat("A", 43) + ".ci-*\n")})))

	loginOpenBrowser = func(string) error { t.Error("the browser opened for a name that is refused"); return nil }
	for _, name := range []string{"web-1", "CI_7"} {
		if _, errs, rc := captureConfigCmd(t, []string{"login", "--timeout", "1s", "--machine", name, "--join", wide}); rc == 0 || joined != "" || !strings.Contains(errs, name) || !strings.Contains(errs, "nothing was changed") {
			t.Fatalf("--machine %s with a code for ci-*: exit %d, joined as %q\n%s", name, rc, joined, errs)
		}
	}

	loginOpenBrowser, loginSignupURL = certCallback(t, true), "https://relay.test/cli-signup"
	for _, at := range []string{"signing in first", "signed in already"} {
		joined = ""
		if _, errs, rc := captureConfigCmd(t, []string{"login", "--machine", "ci-7", "--join", wide}); rc != 0 || joined != "ci-7" {
			t.Fatalf("%s: exit %d, joined as %q, want ci-7\n%s", at, rc, joined, errs)
		}
	}

	// A relay's code, alone or inside the --code-file of an invite, names
	// the machine at the relay.
	m, err := orgcli.ParseMachineCode(code(testRoot, testRecovery, testToken))
	if err != nil {
		t.Fatal(err)
	}
	m.Join = nil
	relayCode := write([]byte(orgcli.FormatMachineCode(m)))
	at := orgcli.FormatMachineCode(orgcli.MachineCode{Relay: m.Relay, Proxy: m.Proxy, Pin: m.Pin})
	for what, args := range map[string][]string{
		"a relay's code":                 {"--join", relayCode},
		"an invite and its relay's code": {"--join", write([]byte(testInvite(t, at))), "--code-file", relayCode},
	} {
		joinCodeSetup(t)
		machinecli.Forget()
		enrolServerName = ""
		_, errs, _ := captureConfigCmd(t, append([]string{"login", "--machine", "box-7"}, args...)) // an invite's own join has no IdP to go to here
		if enrolServerName != "box-7" {
			t.Fatalf("%s: the relay was asked for the name %q, want box-7\n%s", what, enrolServerName, errs)
		}
	}
}

// A name is refused only where the code says another: the name a code of
// nfltr machines add in no organisation carries may be given too.
func TestNameJoins(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		code, machine string
		ok            bool
	}{{"box-1", "", true}, {"box-1", "box-1", true}, {"box-1", "box-2", false}} {
		if err := nameJoins(orgcli.MachineCode{Code: "enr_a", Name: c.code}, c.machine, "nfltr join"); (err == nil) != c.ok {
			t.Errorf("--machine %q with a code for %s: %v", c.machine, c.code, err)
		}
	}
}
