// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/relay/client/orglog"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
)

// The organisation's half of a test machine code, in its real shape.
const (
	testRoot     = "root sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testRecovery = "recovery sha256:" + "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

// testToken is an organisation token's line in its real shape, read from
// testdata: the org module owns the token format (docs-ref
// TestNoCopiesOfOrgIssuer).
var testToken = func() string {
	b, err := os.ReadFile(filepath.Join("testdata", "org-token.txt"))
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(b))
}()

// joinCodeSetup is a fresh machine (config dir empty) and a relay's enrol
// endpoint; code makes a machine code for that relay with join lines.
func joinCodeSetup(t *testing.T) (cfgDir string, gotCode *string, code func(join ...string) []byte) {
	cfgDir = filepath.Dir(configTestSetup(t))
	t.Setenv("NFLTR_SERVER", "")
	t.Setenv("NFLTR_PROXY_URL", "")
	t.Setenv(relaytrust.PinEnv, "")
	machinecli.Forget()
	t.Cleanup(machinecli.Forget)
	srv, gotCode := enrolServer(t)
	t.Cleanup(srv.Close)
	return cfgDir, gotCode, func(join ...string) []byte {
		return []byte(orgcli.FormatMachineCode(orgcli.MachineCode{Code: "enr_test", Relay: srv.Listener.Addr().String(), Proxy: srv.URL,
			Pin: relaytrust.Fingerprint(srv.Certificate().Raw), Join: []byte(strings.Join(join, "\n") + "\n")}))
	}
}

// A typo in any part of a machine code's organisation half is refused
// before the relay is contacted: no relay enrolment, no file written.
func TestJoinCodeChecksTheOrganisationPartFirst(t *testing.T) {
	cfgDir, gotCode, code := joinCodeSetup(t)
	joinLogin = func([]byte, io.Writer, io.Writer) error { t.Fatal("joined"); return nil }
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin })
	for _, join := range [][]string{
		{"root sha256:0123", testRecovery, testToken},                                                               // root cut short
		{testRoot, strings.Replace(testRecovery, "f", "g", 1), testToken},                                           // not hex
		{testRoot, testRecovery, strings.Replace(testToken, "o-a", "o-1", 1)},                                       // organisation id
		{testRoot, testRecovery, strings.Replace(testToken, ".AAAA", ".AA", 1)},                                     // secret
		{testRoot, testRecovery, strings.Replace(testToken, "token-v3", "tokem-v3", 1)},                             // prefix
		{testRoot, testRecovery, "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAA.desk"},                  // a code's seed
		{testRoot, testRecovery, "token nfltr-org-code-v1.o-aaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.desk"}, // a code's organisation id
	} {
		err := JoinMachineCode(code(join...), false, "", io.Discard, io.Discard)
		if err == nil || err.Error() != "the code's organisation part is damaged (a typo?): paste the whole code nfltr machines add printed; nothing was changed" {
			t.Errorf("%q: %v", join, err)
		}
		if *gotCode != "" {
			t.Fatalf("%q: the relay was sent %q", join, *gotCode)
		}
		if ents, _ := os.ReadDir(cfgDir); len(ents) != 0 {
			t.Fatalf("%q: wrote %v", join, ents)
		}
	}
}

// A code for a relay without TLS, not on this machine, is not sent there.
func TestJoinCodeRefusesPlaintext(t *testing.T) {
	//serial: the configuration is named by environment variables
	cfgDir, _, _ := joinCodeSetup(t)
	code := orgcli.FormatMachineCode(orgcli.MachineCode{Code: "enr_test", Relay: "relay.example.com:8443", Proxy: "http://relay.example.com:8444"})
	if err := JoinMachineCode([]byte(code), false, "", io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "not on this machine") {
		t.Errorf("%v, want refused", err)
	}
	if ents, _ := os.ReadDir(cfgDir); len(ents) != 0 {
		t.Errorf("wrote %v", ents)
	}
}

// The organisation's join failing after the relay enrolled this machine
// keeps the enrolment (the relay's code is spent: a machine rolled back
// here could not enrol again), and nfltr join again with the right code
// joins without a second enrolment.
func TestJoinCodeAgainAfterTheOrganisationRefused(t *testing.T) {
	_, gotCode, code := joinCodeSetup(t)
	var joined []string
	joinLogin = func(join []byte, _, _ io.Writer) error {
		joined = append(joined, string(join))
		if len(joined) == 1 {
			return errors.New("the issuer refused the token")
		}
		return nil
	}
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin })
	typo := strings.Replace(testRoot, "0123", "0124", 1) // a typo the shape keeps
	err := JoinMachineCode(code(typo, testRecovery, testToken), false, "", io.Discard, io.Discard)
	if err == nil || !strings.HasPrefix(err.Error(), "the issuer refused the token (the relay enrolment is kept: run nfltr join again") || *gotCode != "enr_test" || !machinecli.HoldsCertificate() {
		t.Fatalf("first join: %v; relay sent %q", err, *gotCode)
	}
	*gotCode = ""
	if err := JoinMachineCode(code(testRoot, testRecovery, testToken), false, "", io.Discard, io.Discard); err != nil || *gotCode != "" {
		t.Fatalf("again: %v; relay sent %q", err, *gotCode)
	}
	if len(joined) != 2 || !strings.HasPrefix(joined[1], testRoot+"\n") {
		t.Fatalf("joined %q", joined)
	}
}

// The organisation's issuer refusing the join (its answer, not an
// outage) of a machine this join enrolled at the relay leaves nothing:
// the relay enrolment is revoked and forgotten, so the machine is neither
// listed as an admin machine of the account nor holds a name it never
// joined with, and the error names the command that makes a code the
// issuer takes (found on a Windows laptop 2026-12-13: win-laptop and win-laptop-2 stayed
// at the relay, ADMIN true, after "groups [all] are outside the issuer's
// policy").
func TestJoinCodeIssuerRefusalLeavesNothing(t *testing.T) {
	_, gotCode, code := joinCodeSetup(t)
	enrolServerRevoked = ""
	joinLogin = func([]byte, io.Writer, io.Writer) error {
		return fmt.Errorf("the code: %w: groups [all] are outside the issuer's policy", orgenrol.ErrIssuerRefused)
	}
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin })
	err := JoinMachineCode(code(testRoot, testRecovery, testToken), false, "", io.Discard, io.Discard)
	if err == nil || *gotCode != "enr_test" {
		t.Fatalf("join: %v; relay sent %q", err, *gotCode)
	}
	name := cmp.Or(orgcli.JoinName([]byte(testToken+"\n")), "laptop") // the token's, else the relay's
	for _, w := range []string{"outside the issuer's policy", "nothing of this join is kept", "nfltr machines add " + name, "then nfltr join here with its code"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the refusal does not say %q: %v", w, err)
		}
	}
	if strings.Contains(err.Error(), "kept: run nfltr join again with the same code") {
		t.Errorf("the refusal asks for the same code again: %v", err)
	}
	if enrolServerRevoked == "" || machinecli.HoldsCertificate() {
		t.Fatalf("the relay enrolment is left: revoked %q, holds a certificate %v", enrolServerRevoked, machinecli.HoldsCertificate())
	}
}

// nfltr login --join (login --relay --code-file) with a machine code
// the issuer refuses leaves nothing either, and names the same next step.
func TestLoginCodeFileIssuerRefusalLeavesNothing(t *testing.T) {
	_, _, code := joinCodeSetup(t)
	enrolServerRevoked = ""
	joinLogin = func([]byte, io.Writer, io.Writer) error {
		return fmt.Errorf("%w: groups [all] are outside the issuer's policy", orgenrol.ErrIssuerRefused)
	}
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin })
	data := code(testRoot, testRecovery, testToken)
	m, err := orgcli.ParseMachineCode(data)
	if err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	rc := enrolCodeFile("-", bytes.NewReader(data), io.Discard, &errb, func(c, _ string, _ []byte) int {
		return enrolCodeAt(cliconfig.NfltrConfig{Server: m.Relay, ProxyURL: m.Proxy, RelayCertSHA256: m.Pin}, "login", c, "")
	})
	if rc != 1 || !strings.Contains(errb.String(), "nothing of this join is kept") || strings.Contains(errb.String(), "Run the same command again") {
		t.Fatalf("exit %d: %s", rc, errb.String())
	}
	if enrolServerRevoked == "" || machinecli.HoldsCertificate() {
		t.Fatalf("the relay enrolment is left: revoked %q, holds a certificate %v", enrolServerRevoked, machinecli.HoldsCertificate())
	}
}

// A relay that refuses the undo's revoke (the machine is no admin of the
// account there): the machine keeps its enrolment, and the error names
// the revoke an admin runs and then the new code.
func TestJoinCodeIssuerRefusalUndoRefused(t *testing.T) {
	_, _, code := joinCodeSetup(t)
	enrolServerRevokeRefused = true
	t.Cleanup(func() { enrolServerRevokeRefused = false })
	joinLogin = func([]byte, io.Writer, io.Writer) error {
		return fmt.Errorf("%w: groups [all] are outside the issuer's policy", orgenrol.ErrIssuerRefused)
	}
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin })
	err := JoinMachineCode(code(testRoot, testRecovery, testToken), false, "", io.Discard, io.Discard)
	for _, w := range []string{"laptop stays enrolled at the relay", "on an admin's machine, nfltr machines revoke laptop", "then a new code: nfltr machines add laptop"} {
		if err == nil || !strings.Contains(err.Error(), w) {
			t.Errorf("the refusal does not say %q: %v", w, err)
		}
	}
	if !machinecli.HoldsCertificate() {
		t.Fatal("the certificate was forgotten though the relay kept the enrolment")
	}
}

// A join that did not finish (the organisation refused the code, say
// expired, after the relay enrolled this machine under the code's name)
// leaves a relay enrolment under that name. A later code for another name
// (the phone's qa: Leave, an expired code, then a new name) enrols at the
// relay again under the new name: kept, the relay machine's name and the
// organisation's differ and nfltr up refused them (CheckOrgName). A code
// for the same name keeps it (TestJoinCodeAgainAfterTheOrganisationRefused).
func TestJoinCodeForAnotherNameEnrolsAgain(t *testing.T) {
	_, gotCode, code := joinCodeSetup(t)
	joinLogin = func([]byte, io.Writer, io.Writer) error { return nil }
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin })
	tok := func(name string) string {
		return "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA." + name
	}
	joinLogin = func([]byte, io.Writer, io.Writer) error { return errors.New("the code expired") }
	if err := JoinMachineCode(code(testRoot, testRecovery, tok("laptop")), false, "", io.Discard, io.Discard); err == nil || *gotCode != "enr_test" {
		t.Fatalf("first join: %v; relay sent %q", err, *gotCode)
	}
	joinLogin = func([]byte, io.Writer, io.Writer) error { return nil }
	*gotCode = ""
	if err := JoinMachineCode(code(testRoot, testRecovery, tok("laptop")), false, "", io.Discard, io.Discard); err != nil || *gotCode != "" {
		t.Fatalf("the same name again: %v; relay sent %q (want the enrolment kept)", err, *gotCode)
	}
	if err := JoinMachineCode(code(testRoot, testRecovery, tok("phone-b")), false, "", io.Discard, io.Discard); err != nil || *gotCode != "enr_test" {
		t.Fatalf("another name: %v; relay sent %q (want a new enrolment)", err, *gotCode)
	}
}

// A machine in no organisation, signed in to an account that does not
// hold the code's organisation (nfltr login --no-org in an account of
// its own), enrols with the code's relay enrolment into the
// organisation's account; one whose account holds it keeps its
// enrolment (a rerun, a person's second machine).
func TestJoinCodeFromAnotherAccountEnrolsAgain(t *testing.T) {
	_, gotCode, code := joinCodeSetup(t)
	joinLogin = func([]byte, io.Writer, io.Writer) error { return errors.New("the code expired") }
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin; loginAccountOrg = orgcli.AccountOrg })
	tok := "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.laptop"
	_ = JoinMachineCode(code(testRoot, testRecovery, tok), false, "", io.Discard, io.Discard) // the first enrolment
	joinLogin = func([]byte, io.Writer, io.Writer) error { return nil }
	for _, c := range []struct {
		held string
		want string
	}{{"o-aaaaaaaaaaaaaaaaaaaaaaaaaa", ""}, {"", "enr_test"}, {"o-bbbbbbbbbbbbbbbbbbbbbbbbbb", "enr_test"}} {
		loginAccountOrg = func() (string, error) { return c.held, nil }
		*gotCode = ""
		if err := JoinMachineCode(code(testRoot, testRecovery, tok), false, "", io.Discard, io.Discard); err != nil || *gotCode != c.want {
			t.Fatalf("account holding %q: %v; relay sent %q, want %q", c.held, err, *gotCode, c.want)
		}
	}
}

// A join interrupted after the relay enrolled this machine and before the
// relay was saved (the journey's interrupts story, enrol/save-relay)
// leaves a certificate for the code's relay and a config naming another:
// nfltr join again with the same code saves that relay and joins, with no
// second enrolment (the relay's code is spent).
func TestJoinCodeAgainAfterTheRelaySaveWasInterrupted(t *testing.T) {
	_, gotCode, code := joinCodeSetup(t)
	joinLogin = func([]byte, io.Writer, io.Writer) error { return errors.New("interrupted") }
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin })
	c := code(testRoot, testRecovery, testToken)
	if err := JoinMachineCode(c, false, "", io.Discard, io.Discard); err == nil || *gotCode != "enr_test" {
		t.Fatalf("first join: %v; relay sent %q", err, *gotCode)
	}
	if err := cliconfig.SaveConfig(cliconfig.NfltrConfig{}); err != nil { // the save the interrupt cut
		t.Fatal(err)
	}
	joinLogin = func([]byte, io.Writer, io.Writer) error { return nil }
	*gotCode = ""
	if err := JoinMachineCode(c, false, "", io.Discard, io.Discard); err != nil || *gotCode != "" {
		t.Fatalf("again: %v; relay sent %q (want the enrolment kept)", err, *gotCode)
	}
	m, _ := orgcli.ParseMachineCode(c)
	if got := cliconfig.LoadConfig(); got.Server != m.Relay || got.ProxyURL != m.Proxy || got.RelayCertSHA256 != m.Pin {
		t.Fatalf("saved relay %q %q %q, want the code's %q %q %q", got.Server, got.ProxyURL, got.RelayCertSHA256, m.Relay, m.Proxy, m.Pin)
	}
}

// A machine the relay no longer accepts (its organisation revoked it)
// joining with a code under a new name kept its revoked relay
// certificate, so its organisation join could not read the member log and
// "kept" the dead enrolment: exit 0, nothing fixed. The code's relay
// enrolment now enrols it again, saying so.
func TestJoinCodeOnARevokedMachineEnrolsAgain(t *testing.T) {
	_, gotCode, code := joinCodeSetup(t)
	joinLogin = func([]byte, io.Writer, io.Writer) error { return errors.New("the code expired") }
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin; loginAccountOrg = orgcli.AccountOrg })
	tok := "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.laptop"
	_ = JoinMachineCode(code(testRoot, testRecovery, tok), false, "", io.Discard, io.Discard) // the first enrolment
	joinLogin = func([]byte, io.Writer, io.Writer) error { return nil }
	loginAccountOrg = func() (string, error) {
		return "", fleetapi.NewStatusError(http.StatusUnauthorized, errors.New("unknown machine certificate"))
	}
	*gotCode = ""
	var stderr bytes.Buffer
	if err := JoinMachineCode(code(testRoot, testRecovery, tok), false, "", io.Discard, &stderr); err != nil || *gotCode != "enr_test" {
		t.Fatalf("join on a revoked machine: %v; relay sent %q, want a new enrolment", err, *gotCode)
	}
	if !strings.Contains(stderr.String(), "no longer accepts this machine") {
		t.Fatalf("the join did not say why it enrols again:\n%s", stderr.String())
	}
}

// nfltr join with a relay code alone (what nfltr-relay serve tells its
// first machine to run) is that machine's first login: at a terminal it
// makes the organisation of one, as nfltr login does; with no terminal it
// makes none and names the command that makes it.
func TestJoinRelayCodeMakesAnOrganisationOfOne(t *testing.T) {
	origInter, origInit, origAcct, origIn := loginInteractive, loginOrgInit, loginAccountOrg, machineNameStdin
	t.Cleanup(func() {
		loginInteractive, loginOrgInit, loginAccountOrg, machineNameStdin = origInter, origInit, origAcct, origIn
	})
	loginAccountOrg = func() (string, error) { return "", nil }
	for _, tty := range []bool{true, false} {
		_, gotCode, code := joinCodeSetup(t)
		m, err := orgcli.ParseMachineCode(code())
		if err != nil {
			t.Fatal(err)
		}
		m.Join = nil
		loginInteractive = func() bool { return tty }
		machineNameStdin = strings.NewReader("\n")
		inits := 0
		loginOrgInit = func() int { inits++; return 0 }
		var out, errb bytes.Buffer
		if err := JoinMachineCode([]byte(orgcli.FormatMachineCode(m)), false, "", &out, &errb); err != nil || *gotCode != "enr_test" {
			t.Fatalf("tty %v: %v; relay sent %q\n%s%s", tty, err, *gotCode, out.String(), errb.String())
		}
		if text := errb.String(); !tty {
			// An invite's relay code: the invite joins next, so not a word.
			joinCodeSetup(t)
			errb.Reset()
			if err := EnrolRelayCode([]byte(orgcli.FormatMachineCode(m)), "", &errb); err != nil || inits != 0 || strings.Contains(errb.String(), "organisation") {
				t.Fatalf("an invite's relay code: %v, %d inits\n%s", err, inits, errb.String())
			}
			errb.Reset()
			errb.WriteString(text)
		}
		if (inits == 1) != tty || tty == strings.Contains(errb.String(), "Make one later with nfltr org init") {
			t.Fatalf("tty %v: %d inits\n%s%s", tty, inits, out.String(), errb.String())
		}
	}
}

// nfltr join --machine with an organisation's code: the name in the
// code's text is a hint, enough to refuse a name it cannot be for before
// the relay enrols anything; a code for several names is asked for the
// name given, and a refusal by the code's signed entry comes back as it
// is, naming its own next command.
func TestJoinCodeMachineNameIsAskedOfTheCode(t *testing.T) {
	//serial: the join step is a package variable
	_, gotCode, code := joinCodeSetup(t)
	var asked []byte
	joinLogin = func(join []byte, _, _ io.Writer) error { asked = join; return nil }
	t.Cleanup(func() { joinLogin = orgcli.JoinLogin })
	one := "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.laptop"
	many := "token nfltr-org-code-v1.o-aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.ci-*"
	err := JoinMachineCode(code(testRoot, testRecovery, one), false, "desk", io.Discard, io.Discard)
	if err == nil || *gotCode != "" || asked != nil || !strings.Contains(err.Error(), "--machine desk: this code is for the one machine name laptop (nfltr machines add laptop made it): run nfltr join without --machine; nothing was changed") {
		t.Fatalf("--machine against a code for one name: %v; relay sent %q", err, *gotCode)
	}
	err = JoinMachineCode(code(testRoot, testRecovery, many), false, "web-1", io.Discard, io.Discard)
	if err == nil || *gotCode != "" || asked != nil || !strings.Contains(err.Error(), "--machine web-1: this code is for machines named ci-*: run nfltr join --machine NAME with a name that begins so; nothing was changed") {
		t.Fatalf("--machine outside the code's names: %v; relay sent %q", err, *gotCode)
	}
	if err := JoinMachineCode(code(testRoot, testRecovery, many), false, "ci-7", io.Discard, io.Discard); err != nil {
		t.Fatalf("--machine ci-7 with a code for ci-*: %v", err)
	}
	if got := orgcli.JoinName(asked); got != "ci-7" {
		t.Fatalf("the join asked the code for %q, want ci-7", got)
	}
	refused := &orglog.CodeError{Why: orglog.CodeSpent}
	joinLogin = func([]byte, io.Writer, io.Writer) error {
		return fmt.Errorf("this code was used: %w; nothing was changed", refused)
	}
	err = JoinMachineCode(code(testRoot, testRecovery, many), false, "ci-8", io.Discard, io.Discard)
	if err == nil || strings.Contains(err.Error(), "run nfltr join again with the same code") {
		t.Fatalf("a refusal by the code's entry: %v, want it without a second next step", err)
	}
}
