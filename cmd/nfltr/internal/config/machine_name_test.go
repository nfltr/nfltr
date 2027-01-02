// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
)

// TestRelayMachineName: with a relay's code the machine's name is
// --machine's, else at a terminal the person's answer (Enter: the host
// name, cleaned), else the code's with a line naming --machine (never
// silently "admin"). An answer that is no name is refused, naming the
// command again; what follows the answer stays for the next prompt.
func TestRelayMachineName(t *testing.T) {
	origInter, origHost := loginInteractive, hostName
	t.Cleanup(func() { loginInteractive, hostName = origInter, origHost })
	hostName = func() (string, error) { return "Ana's_MacBook--Pro.local", nil }
	var errb bytes.Buffer
	if got, err := relayMachineName("box", "eng-1", "r:1", "join", strings.NewReader(""), &errb); got != "box" || err != nil || errb.Len() != 0 {
		t.Fatalf("--machine box: %q %v %q", got, err, errb.String())
	}
	loginInteractive = func() bool { return false }
	if got, err := relayMachineName("", "", "r:1", "login --relay", strings.NewReader("laptop\n"), &errb); got != "" || err != nil {
		t.Fatalf("no terminal: %q %v, want the code's name", got, err)
	}
	if codeNameNote("", "", "login --relay", &errb); !strings.Contains(errb.String(), "its code's name") || !strings.Contains(errb.String(), "nfltr login --relay --machine NAME") {
		t.Fatalf("the code's name, enrolled: %q, want the flag named", errb.String())
	}
	loginInteractive = func() bool { return true }
	errb.Reset()
	// A code that says its machine's name asks nothing, at a terminal
	// too: the name the operator gave is the machine's.
	if got, err := relayMachineName("", "eng-1", "r:1", "join", strings.NewReader("typed\n"), &errb); got != "" || err != nil || !strings.Contains(errb.String(), "is eng-1, as its code says") || !strings.Contains(errb.String(), "nfltr join --machine NAME") || strings.Contains(errb.String(), "ana-s") {
		t.Fatalf("a code made for eng-1: %q %v %q, want its name, not asked", got, err, errb.String())
	}
	errb.Reset()
	if codeNameNote("", "eng-1", "join", &errb); errb.Len() != 0 {
		t.Fatalf("the name is said twice: %q", errb.String())
	}
	if got, err := relayMachineName("", "", "r:1", "join", strings.NewReader("\n"), &errb); got != "ana-s-macbook-pro" || err != nil || !strings.Contains(errb.String(), "[ana-s-macbook-pro]") {
		t.Fatalf("Enter: %q %v %q, want the host name, cleaned", got, err, errb.String())
	}
	in := strings.NewReader("web1\ncorrect horse\n")
	if got, err := relayMachineName("", "", "r:1", "join", in, io.Discard); got != "web1" || err != nil {
		t.Fatalf("typed web1: %q %v", got, err)
	}
	if rest, _ := io.ReadAll(in); string(rest) != "correct horse\n" {
		t.Fatalf("the next prompt's input: %q", rest)
	}
	if _, err := relayMachineName("", "", "r:1", "join", strings.NewReader("Web 1\n"), io.Discard); err == nil || !strings.Contains(err.Error(), "run nfltr join again") || !strings.Contains(err.Error(), "--machine NAME") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("typed a non-name: %v", err)
	}
	hostName = func() (string, error) { return "", errors.New("no host name") }
	errb.Reset()
	if got, err := relayMachineName("", "", "r:1", "join", strings.NewReader("\n"), &errb); got != "" || err != nil || !strings.Contains(errb.String(), "Enter: the code's name") {
		t.Fatalf("no host name, Enter: %q %v %q", got, err, errb.String())
	}
}

// TestJoinRelayCodeNamesTheMachine: nfltr join with a relay's code asks
// the relay for the name typed at the prompt (or --machine); --machine
// with nfltr machines add's code (its organisation binds the code's name)
// is refused before the relay is contacted.
func TestJoinRelayCodeNamesTheMachine(t *testing.T) {
	origInter, origInit, origAcct, origIn := loginInteractive, loginOrgInit, loginAccountOrg, machineNameStdin
	t.Cleanup(func() {
		loginInteractive, loginOrgInit, loginAccountOrg, machineNameStdin = origInter, origInit, origAcct, origIn
	})
	loginAccountOrg = func() (string, error) { return "", nil }
	loginOrgInit = func() int { return 0 }
	loginInteractive = func() bool { return true }
	for _, c := range []struct{ typed, named, flag, want string }{{"web1\n", "", "", "web1"}, {"", "", "box", "box"}, {"web1\n", "eng-1", "", ""}, {"", "eng-1", "box", "box"}} {
		_, gotCode, code := joinCodeSetup(t)
		m, err := orgcli.ParseMachineCode(code())
		if err != nil {
			t.Fatal(err)
		}
		m.Join, m.Name = nil, c.named
		machineNameStdin = strings.NewReader(c.typed)
		var out, errb bytes.Buffer
		if err := JoinMachineCode([]byte(orgcli.FormatMachineCode(m)), false, c.flag, &out, &errb); err != nil || *gotCode != "enr_test" || enrolServerName != c.want {
			t.Fatalf("%+v: %v; relay got %q as %q\n%s%s", c, err, *gotCode, enrolServerName, out.String(), errb.String())
		}
	}
	// An invite's relay code: the host name, said and not asked.
	origHost := hostName
	t.Cleanup(func() { hostName = origHost })
	hostName = func() (string, error) { return "ana-laptop.local", nil }
	for _, c := range []struct{ named, flag, want, says string }{{"", "", "ana-laptop", "is ana-laptop, its host name (another: nfltr join --machine NAME)"}, {"", "box", "box", ""}, {"ana-2", "", "", "is ana-2, as its code says"}} {
		_, gotCode, code := joinCodeSetup(t)
		m, _ := orgcli.ParseMachineCode(code())
		m.Join, m.Name = nil, c.named
		machineNameStdin = strings.NewReader("typed\n")
		var errb bytes.Buffer
		if err := EnrolRelayCode([]byte(orgcli.FormatMachineCode(m)), c.flag, &errb); err != nil || *gotCode != "enr_test" || enrolServerName != c.want ||
			!strings.Contains(errb.String(), c.says) || strings.Contains(errb.String(), "Name of this machine") {
			t.Fatalf("an invite's code %+v: %v; relay got %q as %q\n%s", c, err, *gotCode, enrolServerName, errb.String())
		}
	}
	loginInteractive = func() bool { return false }
	_, _, code := joinCodeSetup(t)
	m, _ := orgcli.ParseMachineCode(code())
	m.Join = nil
	var errb bytes.Buffer
	if err := JoinMachineCode([]byte(orgcli.FormatMachineCode(m)), false, "", io.Discard, &errb); err != nil || enrolServerName != "" || !strings.Contains(errb.String(), "its code's name (above); a machine chooses its own with nfltr join --machine NAME") {
		t.Fatalf("no terminal, no --machine: %v, asked %q\n%s", err, enrolServerName, errb.String())
	}
	_, gotCode, code := joinCodeSetup(t)
	err := JoinMachineCode(code(testRoot, testRecovery, testToken), false, "box", io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "run nfltr join without --machine") || *gotCode != "" {
		t.Fatalf("--machine with machines add's code: %v, relay sent %q", err, *gotCode)
	}
}
