// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An invite from a machine that mints no relay code (not the relay's admin
// machine) names its relay: the address, URL and pin, public, no code. It
// enrols nothing by itself, and nfltr join on a machine with no relay
// account refuses before any change, naming the one command that signs
// in at that relay and joins.
func TestInviteNamesItsRelay(t *testing.T) {
	h, _ := peopleSetup(t, "ana@example.com")
	at := FormatMachineCode(MachineCode{Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444", Pin: "ab12"})
	h.env.relayCode = func(string) (string, error) { return at, nil }
	code, invite, errs := h.people("invite", "ana@example.com")
	if code != 0 {
		t.Fatalf("invite: %d %s", code, errs)
	}
	if !strings.Contains(errs, "nfltr login --join") || !strings.Contains(errs, "--code-file") || !strings.Contains(errs, "nfltr-relay machines code --name ana") {
		t.Fatalf("the invite's words name no sign-in at its relay:\n%s", errs)
	}
	b, err := parseInviteBundle([]byte(invite))
	if err != nil || b.Relay != at {
		t.Fatalf("the invite %q: %+v %v, want relay %s", invite, b, err, at)
	}
	if EnrolsByItself([]byte(invite)) {
		t.Fatal("an invite naming its relay without a code enrols by itself")
	}
	if r, ok := InviteRelay([]byte(invite)); !ok || r.Relay != "relay.lan:8443" || r.Code != "" {
		t.Fatalf("InviteRelay: %+v %v", r, ok)
	}

	d := h.device(t)
	d.enrolCode = func([]byte, string, io.Writer) error {
		t.Fatal("enrolled with an address")
		return nil
	}
	code, _, errs = join(d, invite, "--code-file", "-")
	if code != 1 || !strings.Contains(errs, "nfltr login --join INVITE --code-file CODE") || !strings.Contains(errs, "relay.lan:8443") {
		t.Fatalf("join with no relay account: %d %s", code, errs)
	}
	if _, err := os.Stat(filepath.Join(d.dir, "machine")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused join left %s: %v", d.dir, err)
	}
}

// A relay code in an invite lasts an hour, the invite a week: a code the
// relay refuses (spent or expired) names the command that joins with a
// fresh one.
func TestInviteRelayCodeRefusedNamesTheFix(t *testing.T) {
	h, _ := peopleSetup(t, "ana@example.com")
	h.env.relayCode = func(string) (string, error) {
		return FormatMachineCode(MachineCode{Code: "enr_ana", Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444"}), nil
	}
	code, invite, errs := h.people("invite", "ana@example.com")
	if code != 0 {
		t.Fatalf("invite: %d %s", code, errs)
	}
	d := h.device(t)
	d.enrolCode = func([]byte, string, io.Writer) error {
		return errors.New("enrol refused: the code expired")
	}
	code, _, errs = join(d, invite, "--code-file", "-")
	if code != 1 || !strings.Contains(errs, "the code expired") || !strings.Contains(errs, "nfltr login --join INVITE --code-file CODE") {
		t.Fatalf("join with an expired relay code: %d %s", code, errs)
	}
}

func TestInviteBundleRelayAddress(t *testing.T) {
	at := FormatMachineCode(MachineCode{Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444"})
	if m, err := parseRelayAt(at); err != nil || m.Relay != "relay.lan:8443" {
		t.Fatalf("parseRelayAt: %+v %v", m, err)
	}
	for _, bad := range []string{
		FormatMachineCode(MachineCode{Relay: "relay.lan:8443"}),                           // no URL
		FormatMachineCode(MachineCode{Code: "enr_x", Relay: "r:1", Proxy: "https://r:2"}), // a code: not an address
	} {
		if _, err := parseRelayAt(bad); err == nil {
			t.Errorf("%q parsed as a relay address", bad)
		}
	}
	if _, err := ParseMachineCode([]byte(at)); err == nil {
		t.Error("a relay address is a machine code: nfltr join would take it")
	}
}

// An organisation with no sign-in rule (an organisation of one) refuses
// an invite before any signature, naming the one command that adds the
// IdP and invites.
func TestInviteWithoutSignInRuleNamesTheFix(t *testing.T) {
	h, _, _, _ := approveSetup(t)
	before := len(h.keys.summaries)
	code, _, errs := h.people("invite", "ana@example.com")
	if code != 1 || !strings.Contains(errs, "nfltr people invite ana@example.com --sign-in https://YOUR-IDP --client-id ID") || !strings.Contains(errs, "nothing was signed") {
		t.Fatalf("invite with no sign-in rule: %d %s", code, errs)
	}
	if len(h.keys.summaries) != before {
		t.Fatal("a refused invite asked the root")
	}
}
