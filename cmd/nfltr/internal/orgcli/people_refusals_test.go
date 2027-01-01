// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"strings"
	"testing"
)

// The refusals on the way in and out of an organisation name what works
// instead, and come before the root is asked to sign: an invite for a
// member or a removed person, and the removal of an address that was
// never in (a typo answered "removed" while the person meant stays in).
func TestPeopleRefusalsNameTheNextCommand(t *testing.T) {
	t.Parallel()
	h, _ := peopleSetup(t, "ana@example.com")
	code, invite, errs := h.people("invite", "ana@example.com")
	if code != 0 {
		t.Fatalf("invite: %d %s", code, errs)
	}
	d := h.device(t)
	if code, _, errs := join(d, invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("join: %d %s", code, errs)
	}
	refused := func(want string, args ...string) {
		t.Helper()
		asked := len(h.keys.summaries)
		code, out, errs := h.people(args...)
		if code != 1 || out != "" || !strings.Contains(errs, want) || !strings.Contains(errs, "nothing was signed") {
			t.Errorf("nfltr people %s: %d %q %s, want a refusal naming %q", strings.Join(args, " "), code, out, errs, want)
		}
		if n := len(h.keys.summaries) - asked; n != 0 {
			t.Errorf("nfltr people %s asked the root %d times before it refused", strings.Join(args, " "), n)
		}
	}
	refused("then this invite again brings them back", "invite", "ana@example.com")
	refused("nfltr people list", "remove", "anna@example.com")
	if h.memberState(t).RemovedPersons["anna@example.com"] {
		t.Error("the member log removed an address that was never in")
	}
	if code, _, errs := join(d, invite, "--invite-file", "-"); code != 1 || !strings.Contains(errs, "leave first (nfltr logout)") {
		t.Errorf("a join on a machine in the organisation: %d %s", code, errs)
	}
	if code, _, errs := h.people("remove", "ana@example.com"); code != 0 {
		t.Fatalf("remove: %d %s", code, errs)
	}
	refused("nfltr people invite OTHER-EMAIL", "invite", "ana@example.com")
}

// nfltr people invite --allow names one service; the organisation's first
// rule lets every machine of the group the person joins use every service.
// The invite says so, and names the command that ends it, before the root
// signs; with that rule gone it says nothing.
func TestInviteAllowSaysWhatElseThePersonMayUse(t *testing.T) {
	t.Parallel()
	h, _ := peopleSetup(t, "ana@example.com") // people join group web
	h.accessOK("allow", "web", "web/*")
	const note = "Note: ana@example.com will also be able to use * on every machine of group web"
	code, _, errs := h.people("invite", "ana@example.com", "--allow", "web-1/pg")
	if code != 0 || !strings.Contains(errs, note) || !strings.Contains(errs, "nfltr access remove web 'web/*'") {
		t.Fatalf("invite --allow beside a wider rule: %d %s, want %q and its command", code, errs, note)
	}
	h.accessOK("remove", "web", "web/*")
	if code, _, errs := h.people("invite", "bob@example.com", "--allow", "web-1/pg"); code != 0 || strings.Contains(errs, "Note: ") {
		t.Fatalf("invite --allow with no wider rule: %d %s", code, errs)
	}
}

// A rule may name a machine still to come. nfltr people invite then says that
// no invited machine gets the name, and which command gives it; the invite's
// relay code takes another name, and so does a machine called that already.
// Once the machine is in, or with no such rule, the invite says nothing.
func TestInviteForARuleWrittenAhead(t *testing.T) {
	t.Parallel()
	h, _ := peopleSetup(t, "ana@example.com")
	var minted []string
	h.env.relayCode = func(name string) (string, error) {
		minted = append(minted, name)
		return "", errNoRelayCode
	}
	taken := ""
	for _, m := range h.memberState(t).Machines {
		taken = m.Machine
	}
	h.accessOK("allow", "machine:"+taken, "web/pg")
	if code, _, errs := h.people("invite", "bob@example.com"); code != 0 || strings.Contains(errs, "names") {
		t.Fatalf("invite with a rule for a machine that is in: %d %s", code, errs)
	}
	h.accessOK("allow", "machine:ana", "web/pg")
	code, invite, errs := h.people("invite", "ana@example.com")
	const note = "Note: an access rule names ana, not in the organisation yet, and an invited machine never gets such a name: a code gives it (nfltr machines add ana).\n"
	if code != 0 || strings.Count(errs, note) != 1 {
		t.Fatalf("invite: %d %s, want %q once", code, errs, note)
	}
	if len(minted) != 2 || minted[1] != "ana-2" {
		t.Errorf("relay codes minted for %q, want ana's for ana-2", minted)
	}
	d := h.device(t)
	d.self = func() (string, error) { return "ana", nil }
	code, out, errs := join(d, invite, "--invite-file", "-")
	if code != 0 || !strings.Contains(out, "ana@example.com (ana-2)") || !strings.Contains(out, "This machine is ana-2 in the organisation and ana at the relay: the organisation gave the name ana to a machine before, or keeps it for another one.") {
		t.Errorf("join: %d %q %s", code, out, errs)
	}
	if _, out, _ := h.access("help"); !strings.Contains(out, "no invited or paired machine gets that\nname, only one that joins by a code for it (nfltr machines add NAME)") {
		t.Errorf("nfltr access help: %s", out)
	}
}
