// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// testInvite is an invite's text naming relay (a relay code or the
// relay's address; "" none).
func testInvite(t *testing.T, relay string) string {
	t.Helper()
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
	text := "invite " + invite + " root sha256:r recovery sha256:c sign-in idp idp https://idp.example client c1"
	if relay != "" {
		text += " relay " + relay
	}
	return text + "\n"
}

// nfltr login --join INVITE --code-file CODE: an invite that names its
// relay without a code takes the relay operator's code for this machine.
// Each wrong pairing is refused before any change (no enrolment, no
// relay saved), naming the command that works.
func TestLoginJoinCodeRefusals(t *testing.T) {
	cfgPath := configTestSetup(t)
	dir := t.TempDir()
	file := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	at := orgcli.FormatMachineCode(orgcli.MachineCode{Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444"})
	withAddress := file("address.invite", testInvite(t, at))
	withCode := file("code.invite", testInvite(t, orgcli.FormatMachineCode(orgcli.MachineCode{Code: "enr_a", Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444"})))
	hosted := file("hosted.invite", testInvite(t, ""))
	otherRelay := file("other.code", orgcli.FormatMachineCode(orgcli.MachineCode{Code: "enr_b", Relay: "other.lan:8443", Proxy: "https://other.lan:8444"}))
	notACode := file("not.code", "enr_b\n")
	for _, c := range []struct {
		args []string
		rc   int
		want string
	}{
		{[]string{"login", "--join", withAddress}, 1, "nfltr login --join " + withAddress + " --code-file CODE"},
		{[]string{"login", "--join", "-", "--code-file", "-"}, 2, "name the invite's file"},
		{[]string{"login", "--join", withCode, "--code-file", otherRelay}, 2, "the invite carries its relay code: run nfltr login --join " + withCode + " alone"},
		{[]string{"login", "--join", hosted, "--code-file", otherRelay}, 2, "the invite is for nfltr.xyz"},
		{[]string{"login", "--join", withAddress, "--code-file", otherRelay}, 1, "the code is for relay other.lan:8443, the invite for relay.lan:8443"},
		{[]string{"login", "--join", withAddress, "--code-file", notACode}, 1, "--code-file: not a relay code"},
	} {
		if _, stderr, rc := captureConfigCmd(t, c.args); rc != c.rc || !strings.Contains(stderr, c.want) || !strings.Contains(stderr, "nothing was changed") {
			t.Errorf("%q: exit %d, want %d naming %q and nothing changed\n%s", c.args, rc, c.rc, c.want, stderr)
		}
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Fatalf("%q wrote the config: %v", c.args, err)
		}
	}
}

// On a relay of your own an organisation's code without a relay enrolment
// cannot sign the machine in: the browser sign-in is nfltr.xyz's, the wrong
// relay. nfltr login --join and nfltr join both refuse it before any change
// and name the relay's code that does; at nfltr.xyz the sign-in stands.
func TestJoinWithoutARelayAccountOnYourOwnRelay(t *testing.T) {
	//serial: sets environment variables and the login's browser hook
	cfgPath := configTestSetup(t)
	origOpen := loginOpenBrowser
	t.Cleanup(func() { loginOpenBrowser = origOpen })
	loginOpenBrowser = func(u string) error {
		t.Errorf("opened a browser at %s", u)
		return nil
	}
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	join := []byte(testRoot + "\n" + testRecovery + "\n" + "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa." + strings.Repeat("A", 43) + ".laptop-2\n")
	wide := bytes.Replace(join, []byte(".laptop-2"), []byte(".laptop-2*"), 1)
	saved := []byte(orgcli.FormatMachineCode(orgcli.MachineCode{Join: join}))
	named := []byte(orgcli.FormatMachineCode(orgcli.MachineCode{Join: join, Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444"}))
	hosted := []byte(orgcli.FormatMachineCode(orgcli.MachineCode{Join: join, Relay: "nfltr.xyz:443", Proxy: "https://nfltr.xyz"}))
	for _, c := range []struct {
		what, server string
		code         []byte
		relay, name  string // name: what nfltr join, with no --machine, calls this machine
	}{
		{"the saved relay", "mine.lan:8443", saved, "mine.lan:8443", "laptop-2"},
		{"the code's relay", "", named, "relay.lan:8443", "laptop-2"},
		{"a code for any name that begins so", "mine.lan:8443", []byte(orgcli.FormatMachineCode(orgcli.MachineCode{Join: wide})), "mine.lan:8443", "NAME"},
	} {
		t.Setenv("NFLTR_SERVER", c.server)
		t.Setenv("NFLTR_PROXY_URL", "")
		want := "on relay " + c.relay + " run: nfltr relay machines code --data-dir <its data dir> --name laptop-2 --account <a machine of the organisation>; here run nfltr join with the code it prints, then nfltr join again with this one; nothing was changed"
		f := filepath.Join(t.TempDir(), "join.code")
		if err := os.WriteFile(f, c.code, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, stderr, rc := captureConfigCmd(t, []string{"login", "--machine", "laptop-2", "--no-browser", "--timeout", "10ms", "--join", f}); rc != 1 || !strings.Contains(stderr, want) || strings.Contains(stderr, "nfltr.xyz") {
			t.Errorf("%s: nfltr login --join: exit %d, want 1 naming %q\n%s", c.what, rc, want, stderr)
		}
		if err := JoinMachineCode(c.code, false, "", io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), strings.Replace(want, "--name laptop-2", "--name "+c.name, 1)) {
			t.Errorf("%s: nfltr join: %v", c.what, err)
		}
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Fatalf("%s: wrote the config: %v", c.what, err)
		}
	}
	for _, code := range [][]byte{saved, hosted} {
		t.Setenv("NFLTR_SERVER", "")
		if err := JoinMachineCode(code, false, "", io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "run nfltr login --join -") {
			t.Errorf("at nfltr.xyz: %v, want its sign-in", err)
		}
	}
}

// A machine the relay accepts no more (revoked) enrols again before it
// joins by an invite: by the invite's relay code, by its operator's, or by
// the browser sign-in for one of nfltr.xyz's; it is linked to nobody before
// the join. One the relay accepts keeps its enrolment.
func TestRevokedMachineEnrolsAgainForAnInvite(t *testing.T) {
	//serial: the link and the join steps are package variables
	refusal := fleetapi.NewStatusError(http.StatusUnauthorized, errors.New("unknown machine certificate"))
	orig, acct := linkEnrolled, loginAccountOrg
	linkEnrolled = func(io.Writer, io.Writer) error {
		t.Error("linked before the join, to whoever's machine this was")
		return nil
	}
	t.Cleanup(func() { linkEnrolled, loginAccountOrg = orig, acct })
	for _, revoked := range []bool{true, false} {
		_, gotCode, code := joinCodeSetup(t)
		m, err := orgcli.ParseMachineCode(code(testRoot, testRecovery, testToken))
		if err != nil {
			t.Fatal(err)
		}
		m.Join, m.Name = nil, "ana-laptop"
		relay := []byte(orgcli.FormatMachineCode(m))
		loginAccountOrg = func() (string, error) { return "", nil }
		if err := EnrolRelayCode(relay, "ana-laptop", io.Discard); err != nil || *gotCode != m.Code {
			t.Fatalf("the first enrolment: %v, sent %q", err, *gotCode)
		}
		*gotCode = ""
		if revoked {
			loginAccountOrg = func() (string, error) { return "", refusal }
		}
		err = EnrolRelayCode(relay, "ana-laptop", io.Discard)
		if revoked && (err != nil || *gotCode != m.Code) || !revoked && (!errors.Is(err, orgcli.ErrAtRelay) || *gotCode != "") {
			t.Fatalf("revoked %v: %v, the relay was sent %q", revoked, err, *gotCode)
		}
		// An invite of nfltr.xyz's carries no code: the browser.
		opened := false
		open, url := loginOpenBrowser, loginSignupURL
		loginOpenBrowser, loginSignupURL = func(string) error { opened = true; return nil }, "https://relay.test/cli-signup"
		f := filepath.Join(t.TempDir(), "hosted.invite")
		if err := os.WriteFile(f, []byte(testInvite(t, "")), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, _ = captureConfigCmd(t, []string{"login", "--timeout", "50ms", "--join", f})
		loginOpenBrowser, loginSignupURL = open, url
		if opened != revoked {
			t.Errorf("revoked %v: the browser sign-in opened: %v", revoked, opened)
		}
	}
}
