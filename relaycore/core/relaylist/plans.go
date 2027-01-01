// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaylist

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// PlansDomain prefixes every plans signature, so no list or delegation
// signature verifies as one.
const PlansDomain = "nfltr-plans-v1\n"

// Plans is the signed plans file beside the relay list (spec/RelayPlans.tla):
// the plan limits apps show and read, signed by the fleet key under the
// list's delegation. Prices are never in it: the stores show theirs. A
// client takes one only unexpired (AcceptPlans) and within its built-in
// hard bounds (Within), and uses it only while unexpired; else its
// built-in defaults.
type Plans struct {
	Version int64     `json:"version"` // never goes back within an epoch
	Epoch   int64     `json:"epoch"`   // its delegation's epoch
	Expires time.Time `json:"expires"` // the defaults are used from then on
	Tiers   []Tier    `json:"tiers"`
}

// Tier is one plan's limits (a tier of the apps' built-in plans.json).
type Tier struct {
	Tier      string `json:"tier"`
	Cap       int64  `json:"cap"`            // bytes one relayed transfer may carry
	Allowance int64  `json:"allowance"`      // relayed bytes per the plan's period
	Days      int    `json:"days,omitempty"` // a one-time plan's days; else 0
}

type plansFile struct {
	Delegation part `json:"delegation"`
	Plans      part `json:"plans"`
}

// ParsePlans reads and validates a plans body (unknown fields ignored, as
// Parse).
func ParsePlans(b []byte) (Plans, error) {
	var p Plans
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&p); err != nil {
		return Plans{}, fmt.Errorf("the plans file is not valid JSON of the plans format: %w", err)
	}
	switch {
	case p.Version <= 0:
		return Plans{}, errors.New("the plans file has no version")
	case p.Epoch <= 0:
		return Plans{}, errors.New("the plans file has no epoch")
	case p.Expires.IsZero():
		return Plans{}, errors.New("the plans file has no expiry")
	case len(p.Tiers) == 0:
		return Plans{}, errors.New("the plans file has no tiers")
	}
	return p, nil
}

// SignPlans returns the published plans file: delegation
// (SignDelegation's part) and plans signed by fleet, the delegated key,
// with the delegation's epoch.
func SignPlans(fleet ed25519.PrivateKey, delegation, plans []byte) ([]byte, error) {
	var dp part
	if err := json.Unmarshal(delegation, &dp); err != nil {
		return nil, fmt.Errorf("the delegation is not a signed delegation part: %w", err)
	}
	d, err := ParseDelegation(dp.Body)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(d.FleetKey, fleet.Public().(ed25519.PublicKey)) {
		return nil, errors.New("the fleet key is not the one the delegation names: sign with the delegated key, or have the root sign a delegation for this key")
	}
	p, err := ParsePlans(plans)
	if err != nil {
		return nil, err
	}
	if p.Epoch != d.Epoch {
		return nil, fmt.Errorf("the plans file's epoch %d is not the delegation's %d", p.Epoch, d.Epoch)
	}
	return json.Marshal(plansFile{Delegation: dp, Plans: part{Body: plans, Sig: ed25519.Sign(fleet, signed(PlansDomain, plans))}})
}

// VerifyPlans returns the plans in f when one of roots signed the
// delegation and the delegated fleet key signed the plans for its epoch.
func VerifyPlans(f []byte, roots []ed25519.PublicKey) (Plans, Delegation, error) {
	var s plansFile
	if err := json.Unmarshal(f, &s); err != nil {
		return Plans{}, Delegation{}, ErrSignature
	}
	d, err := delegated(s.Delegation, roots)
	if err != nil {
		return Plans{}, Delegation{}, err
	}
	if !ed25519.Verify(d.FleetKey, signed(PlansDomain, s.Plans.Body), s.Plans.Sig) {
		return Plans{}, Delegation{}, ErrSignature
	}
	p, err := ParsePlans(s.Plans.Body)
	if err != nil {
		return Plans{}, Delegation{}, err
	}
	if p.Epoch != d.Epoch {
		return Plans{}, Delegation{}, ErrSignature
	}
	return p, d, nil
}

// ErrPlansExpired is a plans file (or its delegation) past its expiry.
var ErrPlansExpired = errors.New("the plans file is expired; the built-in plans are used")

// ErrPlansRollback is a fetched plans file not newer than the one held.
var ErrPlansRollback = errors.New("the fetched plans file is not newer than the one held; the one held stays while unexpired")

// AcceptPlans is the plans a client takes from fetched file f at now,
// given the plans it holds (nil: none): f verified under roots, it and
// its delegation unexpired, newer than held (epoch, then version). The
// caller then checks Within its hard bounds. Any error: the held plans
// stay while unexpired, then the built-in ones.
func AcceptPlans(f []byte, roots []ed25519.PublicKey, held *Plans, now time.Time) (Plans, error) {
	p, d, err := VerifyPlans(f, roots)
	if err != nil {
		return Plans{}, err
	}
	if !now.Before(d.Expires) || p.Expired(now) {
		return Plans{}, ErrPlansExpired
	}
	if held != nil && !(p.Epoch > held.Epoch || (p.Epoch == held.Epoch && p.Version > held.Version)) {
		return Plans{}, ErrPlansRollback
	}
	return p, nil
}

// Expired is whether p is past its expiry at now: from then on it is not
// used, held or not.
func (p Plans) Expired(now time.Time) bool { return !now.Before(p.Expires) }

// Within checks p against hard bounds, one tier each: p has exactly
// bounds' tiers, and each limit is above zero and at most its bound (a
// one-time plan's days too), so a bad or stolen-key file never loosens a
// limit past what the build allows.
func (p Plans) Within(bounds []Tier) error {
	if len(p.Tiers) != len(bounds) {
		return fmt.Errorf("the plans file has %d tiers, the build %d; the built-in plans are used", len(p.Tiers), len(bounds))
	}
	for _, b := range bounds {
		var t *Tier
		for i := range p.Tiers {
			if p.Tiers[i].Tier == b.Tier {
				t = &p.Tiers[i]
			}
		}
		switch {
		case t == nil:
			return fmt.Errorf("the plans file lacks tier %q; the built-in plans are used", b.Tier)
		case t.Cap <= 0 || t.Cap > b.Cap, t.Allowance <= 0 || t.Allowance > b.Allowance, t.Days < 0 || t.Days > b.Days, (b.Days > 0) != (t.Days > 0):
			return fmt.Errorf("the plans file's tier %q (cap %d, allowance %d, days %d) is outside the build's bounds (cap %d, allowance %d, days %d); the built-in plans are used", b.Tier, t.Cap, t.Allowance, t.Days, b.Cap, b.Allowance, b.Days)
		}
	}
	return nil
}
