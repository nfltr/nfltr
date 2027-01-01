// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaylist

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var planBounds = []Tier{
	{Tier: "free", Cap: 10e9, Allowance: 20e9},
	{Tier: "oneoff", Cap: 500e9, Allowance: 500e9, Days: 14},
}

func plansJSON(t *testing.T, version, epoch int64, expires time.Time, tiers ...Tier) []byte {
	t.Helper()
	if tiers == nil {
		tiers = []Tier{{Tier: "free", Cap: 5e9, Allowance: 10e9}, {Tier: "oneoff", Cap: 250e9, Allowance: 250e9, Days: 7}}
	}
	b, err := json.Marshal(Plans{Version: version, Epoch: epoch, Expires: expires, Tiers: tiers})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (s *signer) signPlans(t *testing.T, plans []byte) []byte {
	t.Helper()
	f, err := SignPlans(s.fleet, s.del, plans)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestPlansAccept (spec/RelayPlans.tla Fetch; mutants plans-rollback,
// plans-expired-taken): a plans file is taken only verified, unexpired
// and newer than the one held.
func TestPlansAccept(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	week := now.Add(7 * 24 * time.Hour)
	p, err := AcceptPlans(s.signPlans(t, plansJSON(t, 5, 1, week)), s.roots(), nil, now)
	if err != nil || p.Version != 5 || p.Tiers[0].Allowance != 10e9 {
		t.Fatalf("a fresh plans file: %+v %v", p, err)
	}
	if _, err := AcceptPlans(s.signPlans(t, plansJSON(t, 5, 1, week)), s.roots(), &p, now); !errors.Is(err, ErrPlansRollback) {
		t.Fatalf("the same version again: %v", err)
	}
	if _, err := AcceptPlans(s.signPlans(t, plansJSON(t, 4, 1, week)), s.roots(), &p, now); !errors.Is(err, ErrPlansRollback) {
		t.Fatalf("a lower version: %v", err)
	}
	if _, err := AcceptPlans(s.signPlans(t, plansJSON(t, 6, 1, week)), s.roots(), &p, week); !errors.Is(err, ErrPlansExpired) {
		t.Fatalf("an expired file: %v", err)
	}
	if !p.Expired(week) || p.Expired(now) {
		t.Fatal("Expired")
	}
	s.rotate(t, 2)
	if q, err := AcceptPlans(s.signPlans(t, plansJSON(t, 1, 2, week)), s.roots(), &p, now); err != nil || q.Epoch != 2 {
		t.Fatalf("a rotated epoch's file: %+v %v", q, err)
	}
}

// TestPlansChain: only the delegated fleet key's plans verify, for its
// epoch, and a list signature is not a plans signature.
func TestPlansChain(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	week := now.Add(7 * 24 * time.Hour)
	other := newSigner(t, 1)
	if _, _, err := VerifyPlans(other.signPlans(t, plansJSON(t, 5, 1, week)), s.roots()); !errors.Is(err, ErrSignature) {
		t.Fatalf("another root's chain: %v", err)
	}
	if _, err := SignPlans(other.fleet, s.del, plansJSON(t, 5, 1, week)); err == nil {
		t.Fatal("signed with a key the delegation does not name")
	}
	if _, err := SignPlans(s.fleet, s.del, plansJSON(t, 5, 2, week)); err == nil {
		t.Fatal("signed for another epoch")
	}
	var f plansFile
	if err := json.Unmarshal(s.signPlans(t, plansJSON(t, 5, 1, week)), &f); err != nil {
		t.Fatal(err)
	}
	f.Plans.Body = []byte(strings.Replace(string(f.Plans.Body), "10000000000", "90000000000", 1))
	b, _ := json.Marshal(f)
	if _, _, err := VerifyPlans(b, s.roots()); !errors.Is(err, ErrSignature) {
		t.Fatalf("a tampered body: %v", err)
	}
	list := s.sign(t, listJSON(t, sample()))
	var lf file
	if err := json.Unmarshal(list, &lf); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(plansFile{Delegation: lf.Delegation, Plans: lf.List})
	if _, _, err := VerifyPlans(b, s.roots()); err == nil {
		t.Fatal("a list's signature verified as a plans signature")
	}
}

// TestPlansWithin (spec/RelayPlans.tla mutant out-of-bounds; Go mutant
// plans-unbounded): a tier past a hard bound, at zero, missing, extra or
// with days where the build has none is refused.
func TestPlansWithin(t *testing.T) {
	t.Parallel()
	ok := []Tier{{Tier: "free", Cap: 10e9, Allowance: 1}, {Tier: "oneoff", Cap: 1, Allowance: 500e9, Days: 14}}
	if err := (Plans{Tiers: ok}).Within(planBounds); err != nil {
		t.Fatalf("at the bounds: %v", err)
	}
	for name, tiers := range map[string][]Tier{
		"cap over":       {{Tier: "free", Cap: 10e9 + 1, Allowance: 1}, ok[1]},
		"allowance over": {ok[0], {Tier: "oneoff", Cap: 1, Allowance: 500e9 + 1, Days: 1}},
		"days over":      {ok[0], {Tier: "oneoff", Cap: 1, Allowance: 1, Days: 15}},
		"no days":        {ok[0], {Tier: "oneoff", Cap: 1, Allowance: 1}},
		"days on free":   {{Tier: "free", Cap: 1, Allowance: 1, Days: 1}, ok[1]},
		"zero cap":       {{Tier: "free", Allowance: 1}, ok[1]},
		"missing":        {ok[0]},
		"unknown":        {ok[0], {Tier: "gold", Cap: 1, Allowance: 1}},
	} {
		if err := (Plans{Tiers: tiers}).Within(planBounds); err == nil || !strings.Contains(err.Error(), "the built-in plans are used") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestPlansUnknownFieldsIgnored: a later signer's field does not make
// pinned clients refuse the file.
func TestPlansUnknownFieldsIgnored(t *testing.T) {
	t.Parallel()
	s := newSigner(t, 1)
	b := []byte(`{"version":3,"epoch":1,"expires":"2026-12-17T12:00:00Z","ad_every":4,"tiers":[{"tier":"free","cap":1,"allowance":1,"later":true}]}`)
	if p, _, err := VerifyPlans(s.signPlans(t, b), s.roots()); err != nil || p.Version != 3 {
		t.Fatalf("%+v %v", p, err)
	}
}
