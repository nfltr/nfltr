// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"bytes"
	"strings"
	"testing"
)

func peopleOn(d env, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	d.stdout, d.stderr = &out, &errb
	return runPeople(args, d), out.String(), errb.String()
}

// nfltr people remove and cancel on an admin's machine, wherever the
// issuer runs: the machine's key signs the issuer's act
// (orgpki BIND:people.admin) and the member log's person-remove; an
// admin removes or cancels a member's, never an admin's (People.tla
// Allowed). Before: "no organisation issuer on this machine".
func TestPeopleRemoveOnAnAdminsMachine(t *testing.T) {
	h, idp := peopleSetup(t, "ana@example.com")
	_, invite, _ := h.people("invite", "ana@example.com")
	ana := h.device(t)
	if code, out, errs := join(ana, invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("ana joins: %d %q %s", code, out, errs)
	}
	if code, out, errs := h.people("set", "ana@example.com", "admin"); code != 0 {
		t.Fatalf("set admin: %d %q %s", code, out, errs)
	}
	idp.Email = "bob@example.com"
	_, invite, _ = h.people("invite", "bob@example.com")
	bob := h.device(t)
	if code, out, errs := join(bob, invite, "--invite-file", "-"); code != 0 {
		t.Fatalf("bob joins: %d %q %s", code, out, errs)
	}
	_, _, _ = h.people("invite", "cy@example.com")
	if open := h.memberState(t).OpenInvites("cy@example.com", h.clock()); len(open) != 1 {
		t.Fatalf("cy's invite in the member log: %v", open)
	}

	if code, _, errs := peopleOn(bob, "remove", "ana@example.com"); code != 1 || !strings.Contains(errs, "ask an admin of") {
		t.Fatalf("bob, a member, removes ana: %d %s", code, errs)
	}
	if code, out, errs := peopleOn(ana, "remove", "cy@example.com"); code != 0 || !strings.Contains(out, "removed cy@example.com's open invite") {
		t.Fatalf("ana removes cy's invite: %d %q %s", code, out, errs)
	}
	// The member log holds the cancel, so no member takes a join by it.
	if open := h.memberState(t).OpenInvites("cy@example.com", h.clock()); len(open) != 0 {
		t.Fatalf("the member log still holds cy's invite open: %v", open)
	}
	code, out, errs := peopleOn(ana, "remove", "bob@example.com")
	if code != 0 || !strings.Contains(out, "removed bob@example.com") || !strings.Contains(out, "organisation certificate revoked") {
		t.Fatalf("ana removes bob: %d %q %s", code, out, errs)
	}
	if _, ok := h.memberState(t).Persons["bob@example.com"]; ok {
		t.Fatal("the member log still holds bob")
	}
}
