// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
)

// people invite --allow (Part B (a)): one approval of the
// root (OpenBatch: one passphrase or Touch ID, its question naming both
// acts) signs the invite and the rule letting the person use the service;
// the issuer takes both. On a relay you run the invite carries the
// person's relay code (Part B (c2)), which nfltr join enrols with first.
func TestInviteAllowOneApprovalAndRelayCode(t *testing.T) {
	h, _ := peopleSetup(t, "ana@example.com")
	relay := h.env.mailbox
	var minted []string
	h.env.relayCode = func(name string) (string, error) {
		minted = append(minted, name)
		return FormatMachineCode(MachineCode{Code: "enr_ana", Relay: "relay.lan:8443", Proxy: "https://relay.lan:8444", Pin: "ab12"}), nil
	}
	before := len(h.keys.summaries)
	code, invite, errs := h.people("invite", "Ana@Example.com", "--allow", "web-1/pg")
	if code != 0 {
		t.Fatalf("invite --allow: %d %q %s", code, invite, errs)
	}
	asked := h.keys.summaries[before:]
	if len(asked) != 1 || !strings.Contains(asked[0], "invite ana@example.com as member") || !strings.Contains(asked[0], "allow ana@example.com to use web-1/pg") {
		t.Fatalf("the root's approvals %q: want one naming the invite and the rule", asked)
	}
	// Its words end with the relay code's hour, not the invite's week.
	if want := "It works once, for ana@example.com, until " + h.clock().Add(time.Hour).UTC().Format(time.RFC3339) + "."; !strings.Contains(errs, want) || !strings.Contains(errs, "After that: nfltr people remove ana@example.com, then invite again") {
		t.Errorf("the invite's words %q, want %q and what to do after the hour", errs, want)
	}
	if len(minted) != 1 || minted[0] != "ana" {
		t.Fatalf("relay codes minted for %q, want [ana]", minted)
	}
	b, err := parseInviteBundle([]byte(invite))
	if err != nil || !strings.HasPrefix(b.Relay, MachineCodePrefix) {
		t.Fatalf("the invite %q: %+v %v", invite, b, err)
	}
	mb, _ := relay()
	r := mb.(*approveRelay)
	want := orgid.Rule{Who: "person:ana@example.com", Where: "machine:web-1", Service: "pg"}
	waitFor(t, "the status carries the rule", func() bool { p := r.policyOf(t); return len(p.Rules) == 1 && p.Rules[0] == want })

	d := h.device(t)
	d.self = func() (string, error) { return "ana", nil } // the name at the relay
	var enrolled []string
	d.enrolCode = func(text []byte, _ string, _ io.Writer) error {
		enrolled = append(enrolled, string(text))
		return nil
	}
	if code, out, errs := join(d, invite, "--invite-file", "-"); code != 0 || !strings.Contains(out, "ana@example.com (ana)") || !strings.Contains(out, "\nNext: nfltr services lists what is online") {
		t.Fatalf("join: %d %q %s", code, out, errs)
	}
	if len(enrolled) != 1 || enrolled[0] != b.Relay {
		t.Fatalf("join enrolled with %q, want the invite's relay code", enrolled)
	}

	// The same rule again signs only the invite; a relay that mints none
	// leaves the invite without a relay code.
	h.env.relayCode = func(string) (string, error) { return "", fmt.Errorf("x: %w", errNoRelayCode) }
	before = len(h.keys.summaries)
	if code, out, errs := h.people("invite", "bob@example.com", "--allow", "web-1/pg"); code != 0 || strings.Contains(out, " relay ") || len(h.keys.summaries)-before != 1 {
		t.Fatalf("bob: %d %q %s, approvals %d", code, out, errs, len(h.keys.summaries)-before)
	}
	if code, _, errs := h.people("invite", "carol@example.com", "--allow", "web-1"); code != 2 {
		t.Fatalf("--allow without a service: %d %s, want 2", code, errs)
	}
}

func TestInviteMachineName(t *testing.T) {
	for in, want := range map[string]string{"ana@example.com": "ana", "Ana.Smith+x@example.com": "ana-smith-x", "-a__b-@e": "a-b"} {
		if got := inviteMachineName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
