// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// setPlans serves a plans file of version with tiers, signed by the
// current fleet key at epoch 1, expiring a day after listT0.
func (s *listServer) setPlans(t *testing.T, version int64, tiers ...relaylist.Tier) {
	t.Helper()
	b, err := json.Marshal(relaylist.Plans{Version: version, Epoch: 1, Expires: listT0.Add(24 * time.Hour), Tiers: tiers})
	must(t, err)
	s.mu.Lock()
	fleet, del := s.fleet, s.del
	s.mu.Unlock()
	f, err := relaylist.SignPlans(fleet, del, b)
	must(t, err)
	s.mu.Lock()
	s.plans = f
	s.mu.Unlock()
}

// tiers is PlanBounds with each free limit set to free.
func tiers(free int64) []relaylist.Tier {
	ts := append([]relaylist.Tier(nil), PlanBounds...)
	ts[0].Cap, ts[0].Allowance = free, free
	return ts
}

func freeAllowance(t *testing.T) (int64, bool) {
	t.Helper()
	ts, ok := tenv(t).plans.signed()
	if !ok {
		return 0, false
	}
	return ts[0].Allowance, true
}

// TestPlansFetchedWithList (spec/RelayPlans.tla Fetch, Use): the plans
// file is fetched with the list and used; a newer one replaces it, an
// older one (rollback) does not, also after a restart.
func TestPlansFetchedWithList(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	if _, ok := tenv(t).plans.signed(); ok {
		t.Fatal("signed plans before any fetch")
	}
	s.setPlans(t, 2, tiers(3e9)...)
	current(t)
	if a, ok := freeAllowance(t); !ok || a != 3e9 {
		t.Fatalf("plans not taken: %d %v", a, ok)
	}
	s.setPlans(t, 1, tiers(4e9)...)
	current(t)
	tenv(t).plans = &plansSource{e: tenv(t).env} // a restart
	current(t)
	if a, _ := freeAllowance(t); a != 3e9 {
		t.Fatalf("an older plans file replaced the held one: %d", a)
	}
	s.setPlans(t, 3, tiers(4e9)...)
	current(t)
	if a, _ := freeAllowance(t); a != 4e9 {
		t.Fatalf("a newer plans file was not taken: %d", a)
	}
}

// TestPlansOutOfBoundsRefused (spec/RelayPlans.tla mutant out-of-bounds;
// Go mutant plans-bounds-unchecked): a signed file past a hard bound is
// never used; the built-in plans stand.
func TestPlansOutOfBoundsRefused(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	s.setPlans(t, 2, tiers(PlanBounds[0].Allowance+1)...)
	current(t)
	if a, ok := freeAllowance(t); ok {
		t.Fatalf("an out-of-bounds plans file is used: %d", a)
	}
}

// TestPlansExpiredDefaults (spec/RelayPlans.tla mutant expired-used; Go
// mutant plans-expired-used): a held plans file stops being used at its
// expiry, also with the server down: the built-in plans stand.
func TestPlansExpiredDefaults(t *testing.T) {
	t.Parallel()
	s := newListServer(t, list(10, rl(5, "a.example", 1)))
	s.setPlans(t, 2, tiers(3e9)...)
	current(t)
	if _, ok := tenv(t).plans.signed(); !ok {
		t.Fatal("plans not taken")
	}
	s.setRaw(nil, 502)
	s.advance(25 * time.Hour)
	current(t)
	if a, ok := freeAllowance(t); ok {
		t.Fatalf("an expired plans file is used: %d", a)
	}
}
