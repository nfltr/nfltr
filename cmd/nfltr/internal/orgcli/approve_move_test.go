// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"slices"
	"strings"
	"testing"
)

// TestApproveMovesByTheRootsOrder (relay spec/onegroup Ask, Apply; BIND:group.movesig):
// a move wish from the dashboard, approved on the root's machine, is one
// root signature on a prompt naming organisation, machine and its groups
// before and after; the issuer applies the order, the next status shows the
// member in them, and the wish is gone.
func TestApproveMovesByTheRootsOrder(t *testing.T) {
	h, ty := fileHarness(t)
	h, relay, org, m := approveOnGroups(t, h, "web,db")
	ty.prompts = nil
	h.ask(relay, dashAsk{ID: "w-1", Act: "move", Name: "web-1", Serial: m.Serial, Groups: []string{"db"}, At: h.clock()})
	if out := h.accessOK("approve"); !strings.Contains(out, "w-1") || !strings.Contains(out, "put web-1 in group db (now group web)") {
		t.Fatalf("approve lists %q", out)
	}
	out := h.accessOK("approve", "w-1")
	if !strings.Contains(out, "web-1 is in group db from now") {
		t.Fatalf("approve w-1: %q", out)
	}
	if len(ty.prompts) != 1 {
		t.Fatalf("move prompts %q, want one", ty.prompts)
	}
	for _, w := range []string{"put web-1 in group db (now group web)", org} {
		if !strings.Contains(ty.prompts[0], w) {
			t.Errorf("the root's prompt %q does not name %q", ty.prompts[0], w)
		}
	}
	if ids := relay.wishIDs(); len(ids) != 0 {
		t.Fatalf("approved wish still pending: %v", ids)
	}
	waitFor(t, "the status shows web-1 in db", func() bool { m, _ := relay.member(t, "web-1"); return slices.Equal(m.Groups, []string{"db"}) })
}

// A move wish into a group outside the issuer's bound, into the groups
// the member holds, or naming a serial that is not the member's current
// one signs nothing (no prompt), sends nothing and is reported failed.
func TestApproveMoveRefusals(t *testing.T) {
	for what, w := range map[string]dashAsk{
		"outside the bound": {Groups: []string{"ops"}},
		"its own groups":    {Groups: []string{"web"}},
		"no groups":         {},
		"an unknown serial": {Groups: []string{"db"}, Serial: "0bad"},
	} {
		t.Run(what, func(t *testing.T) {
			h, ty := fileHarness(t)
			h, relay, org, m := approveOnGroups(t, h, "web,db")
			ty.prompts = nil
			w.ID, w.Act, w.Name, w.At = "w-1", "move", "web-1", h.clock()
			if w.Serial == "" {
				w.Serial = m.Serial
			}
			h.ask(relay, w)
			code, _, errs := h.access("approve", "w-1")
			if code != 1 || !strings.Contains(errs, "nothing was signed") {
				t.Fatalf("approve: exit %d %s, want refused", code, errs)
			}
			if len(ty.prompts) != 0 || relay.orders(org) != 0 || len(relay.reported()) != 1 {
				t.Fatalf("a refused move: prompts %q, %d requests, reported %q", ty.prompts, relay.orders(org), relay.reported())
			}
		})
	}
}
