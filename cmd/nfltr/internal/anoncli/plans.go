// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// The signed plans file beside the relay list (relay-core
// spec/RelayPlans.tla): plan limits (the free tier's cap and bytes a day,
// the passes' caps and allowances) signed by the fleet key under the
// list's delegation, fetched with the list. One is taken only when it
// verifies under rootKeys, is unexpired, newer than the one held
// (relaylist.AcceptPlans) and within PlanBounds; it is used only while
// unexpired. Else the caller's built-in plans stand (SignedPlans false).
// Prices are never in it: the stores show theirs.
var (
	// PlanBounds are the build's hard bounds, one per tier of the apps'
	// plans: a signed file past one is refused, so a
	// bad file or a stolen fleet key never loosens a limit past them.
	PlanBounds = []relaylist.Tier{
		{Tier: "free", Cap: 10_000_000_000, Allowance: 20_000_000_000},
		{Tier: "plus", Cap: 100_000_000_000, Allowance: 2_000_000_000_000},
		{Tier: "oneoff", Cap: 500_000_000_000, Allowance: 500_000_000_000, Days: 14},
	}
)

// plansURL is the plans file's address, beside the list's.
func (s *plansSource) url() string {
	return strings.TrimSuffix(s.e.listURL, "relays.v2.json") + "plans.v1.json"
}

// plansSource is the newest verified plans file taken (cached on disk
// beside the list).
type plansSource struct {
	e      *env
	mu     sync.Mutex
	loaded bool
	have   bool
	p      relaylist.Plans
}

func (s *plansSource) file() string {
	f := s.e.relays.file()
	if f == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(f), "plans.v1.json")
}

// fetch fetches the plans file and takes it when adoptPlans does (with
// the list: relaySource.current).
func (s *plansSource) fetch(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	if b, err := s.e.fetchURL(ctx, s.url()); err == nil {
		s.adoptPlans(b)
	}
}

// load reads the cached file, once (s.mu held): the rollback floor.
func (s *plansSource) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	b, err := os.ReadFile(s.file())
	if err != nil {
		return
	}
	if p, _, err := relaylist.VerifyPlans(b, s.e.rootKeys); err == nil && p.Within(PlanBounds) == nil {
		s.p, s.have = p, true
	}
}

// adoptPlans takes b when relaylist.AcceptPlans does and it is within
// PlanBounds (s.mu held); kept on disk first.
func (s *plansSource) adoptPlans(b []byte) {
	var held *relaylist.Plans
	if s.have {
		held = &s.p
	}
	p, err := relaylist.AcceptPlans(b, s.e.rootKeys, held, s.e.listNow())
	if err != nil || p.Within(PlanBounds) != nil {
		return
	}
	if f := s.file(); f != "" && os.MkdirAll(filepath.Dir(f), 0o700) == nil { // nosemgrep: incorrect-default-permission -- a directory needs x; 0o700 is owner-only
		_ = atomicfile.Write(f, b, 0o600)
	}
	s.p, s.have = p, true
}

// SignedPlans is the plan limits in use from the signed plans file: the
// held one while unexpired; false: none, or expired (the caller's
// built-in plans stand). It does not fetch (the list's fetch did).
func SignedPlans() ([]relaylist.Tier, bool) { return procEnv.plans.signed() }

func (plans *plansSource) signed() ([]relaylist.Tier, bool) {
	if len(plans.e.rootKeys) == 0 {
		return nil, false
	}
	plans.mu.Lock()
	defer plans.mu.Unlock()
	plans.load()
	if !plans.have || plans.p.Expired(plans.e.listNow()) {
		return nil, false
	}
	return plans.p.Tiers, true
}
