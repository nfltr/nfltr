// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/appenrol/idptest"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// The second person: an organisation's first rule lets everyone use every
// service. nfltr people invite --allow asks whether to end it, and a yes
// is signed with the invite and its rule under one approval that names all
// three. A no, a lost terminal or none leaves the rules; an invite without
// --allow says what the person may use.
func TestInviteEndsTheFirstRule(t *testing.T) {
	t.Parallel()
	h, r, _, _ := approveOnGroups(t, newHarness(t), "all,web")
	idp := idptest.New("ana@example.com")
	t.Cleanup(idp.Close)
	h.ok("sso", "add", "--id", "idp", "--issuer", idp.URL, "--client-id", "nfltr-cli", "--groups", "all")
	named := func(who string) orgid.Rule {
		return orgid.Rule{Who: "person:" + who + "@example.com", Where: "machine:web-1", Service: "pg"}
	}
	rules := func(want ...orgid.Rule) {
		t.Helper()
		waitFor(t, "the rules", func() bool { return slices.Equal(r.policyOf(t).Rules, want) })
	}
	const note = "be able to use * on every machine of group all"
	rules(everyRule)
	if code, _, errs := h.people("invite", "zoe@example.com"); code != 0 || !strings.Contains(errs, "Note: zoe@example.com will "+note) {
		t.Fatalf("an invite that names no service: %d %s", code, errs)
	}

	answer, fail, asked := false, error(nil), 0
	h.env.confirm = func(prompt string) (bool, error) {
		if !strings.Contains(prompt, "End that rule") {
			t.Errorf("asked %q", prompt)
		}
		asked++
		return answer, fail
	}
	h.env.tty = func() bool { return false }
	if code, _, errs := h.people("invite", "kim@example.com", "--allow", "web-1/pg"); code != 0 || asked != 0 || !strings.Contains(errs, "will also "+note) {
		t.Fatalf("no terminal: %d, asked %d\n%s", code, asked, errs)
	}
	rules(everyRule, named("kim"))
	h.env.tty = func() bool { return true }
	fail = errors.New("the terminal is gone")
	before := len(h.keys.summaries)
	if code, _, errs := h.people("invite", "lee@example.com", "--allow", "web-1/pg"); code != 1 || !strings.Contains(errs, "nothing was signed") || len(h.keys.summaries) != before {
		t.Fatalf("a lost terminal: %d %s", code, errs)
	}
	fail = nil
	if code, _, errs := h.people("invite", "lee@example.com", "--allow", "web-1/pg"); code != 0 || !strings.Contains(errs, "will also "+note) {
		t.Fatalf("a no: %d %s", code, errs)
	}
	rules(everyRule, named("kim"), named("lee"))

	answer, before = true, len(h.keys.summaries)
	code, _, errs := h.people("invite", "ana@example.com", "--allow", "web-1/pg")
	if code != 0 || strings.Contains(errs, "Note: ") {
		t.Fatalf("a yes: %d %s", code, errs)
	}
	q := h.keys.summaries[before:]
	if len(q) != 1 || !strings.Contains(q[0], "invite ana@example.com as member") || !strings.Contains(q[0], "allow ana@example.com to use web-1/pg") || !strings.Contains(q[0], "remove the rule that lets every machine use every service") {
		t.Fatalf("the root's approvals %q: want one naming the invite, the rule and the removal", q)
	}
	rules(named("kim"), named("lee"), named("ana"))
	asked = 0
	if code, _, errs := h.people("invite", "sam@example.com", "--allow", "web-1/pg"); code != 0 || asked != 0 {
		t.Fatalf("with the first rule gone: %d, asked %d\n%s", code, asked, errs)
	}
}
