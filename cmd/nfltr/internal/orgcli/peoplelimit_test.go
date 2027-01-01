// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// nfltr people limit is one root signature over the rules with the number,
// which nfltr access allow after it keeps; the same number signs nothing,
// and the command names what an issuer from before does with it.
func TestPeopleLimitSignsTheNumber(t *testing.T) {
	t.Parallel()
	h, relay, _, _ := approveSetup(t)
	h.accessOK("allow", "web", "web-1/pg")
	if code, out, errs := h.people("limit", "2"); code != 0 || !strings.Contains(out, "a member may have up to 2 machines") || errs != "" {
		t.Fatalf("limit 2: %d %q %q", code, out, errs)
	}
	if p := relay.policyOf(t); p.Machines != 2 || len(p.Rules) != 1 || p.Number != 2 {
		t.Fatalf("the rules after limit 2: %+v", p)
	}
	if code, out, _ := h.people("limit", "2"); code != 0 || !strings.Contains(out, "nothing was signed") {
		t.Fatalf("the same limit again: %d %q", code, out)
	}
	h.accessOK("remove", "web", "web-1/pg")
	if p := relay.policyOf(t); p.Machines != 2 || len(p.Rules) != 0 {
		t.Fatalf("the rules after access remove: %+v, want the limit kept", p)
	}
	if code, out, _ := h.people("limit", "0"); code != 0 || !strings.Contains(out, "as many machines as they like") {
		t.Fatalf("limit 0: %d %q", code, out)
	}
	if p := relay.policyOf(t); p.Machines != 0 {
		t.Fatalf("the rules after limit 0: %+v", p)
	}
	for _, args := range [][]string{{"limit"}, {"limit", "two"}, {"limit", "1", "2"}} {
		if code, _, errs := h.people(args...); code != 2 || !strings.Contains(errs, "nfltr people limit N") {
			t.Errorf("%q: exit %d %q, want a usage refusal", args, code, errs)
		}
	}
}

// liveOf counts what the issuer counts: a revoked machine, one that renews
// no more and another person's take no place.
func TestLiveOf(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	st := orgpki.Status{Members: []orgpki.StatusMember{
		{Name: "a-1", Person: "ana@example.com", NotAfter: now.Add(time.Hour)},
		{Name: "a-2", Person: "ana@example.com", NotAfter: now.Add(time.Hour), Revoked: true},
		{Name: "a-3", Person: "ana@example.com", NotAfter: now.Add(-orgpki.RenewGrace)},
		{Name: "b-1", Person: "bea@example.com", NotAfter: now.Add(time.Hour)},
	}}
	if got := liveOf(st, "ana@example.com", now); len(got) != 1 || got[0] != "a-1" {
		t.Fatalf("ana's machines %v, want a-1 alone", got)
	}
}
