// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

// The root's lists a machine may go by (spec/rootheld/RulesFloor.tla): the
// access rules, which the issuer's status carries, and the version of rules
// and members, which the relay carries. Who carries a list also says, with
// a key of its own, that it is the newest one, so a machine keeps the
// highest number of each it was shown by who does not carry it: a
// checkpoint, signed by the root or an admin, or a list the root signed. It
// goes by no list numbered lower, also after a restart (MarksFile). A
// carrier's word (the stamp's version) is no such number: a false high one
// would refuse the root's own newest list for good.

import (
	"fmt"

	"github.com/nfltr/nfltr/relay/client/orghosted"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// Newest is the highest number of each of the root's lists that v was
// shown, by a checkpoint or by the root's signature.
func (v *Verifier) Newest() orglog.Numbers {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.newest
}

// shown raises v.newest to n (RulesFloor.tla fl). Callers hold mu.
func (v *Verifier) shown(n orglog.Numbers) { v.newest = v.newest.Max(n) }

// ShowRules raises v's newest number of the access rules to sp's when v's
// root signed sp; the rules themselves come with the issuer's status.
func (v *Verifier) ShowRules(sp SignedPolicy) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	p, err := VerifyPolicy(sp, v.root, v.orgID)
	if err != nil {
		return err
	}
	v.shown(orglog.Numbers{Rules: p.Number})
	return nil
}

// showHeld raises v.newest to the numbers of the version h holds, which the
// root signed. Callers hold mu.
func (v *Verifier) showHeld(h *HostedVerifier) {
	held := h.Held()
	if held == nil {
		return
	}
	n := orglog.Numbers{Version: held.Number}
	if p, err := h.Policy(); err == nil && p != nil {
		n.Rules = p.Number
	}
	v.shown(n)
}

// keptBack ends the error of a list older than the newest shown.
const keptBack = "the root's newer list is on its way, or its carrier keeps it back (nfltr org status on this machine names both numbers, and on the issuer's machine the ones in force)"

// rulesBehind refuses the access rules numbered n when v was shown a higher
// number. Callers hold mu.
func (v *Verifier) rulesBehind(n int64) error {
	if n >= v.newest.Rules {
		return nil
	}
	return fmt.Errorf("the organisation's root signed access rules %d, by an admin's checkpoint or its own signature, and this machine holds only %d: no rule admits until it holds the newer ones; %s", v.newest.Rules, n, keptBack)
}

// versionBehind refuses the version numbered n of rules and members, as
// rulesBehind. Callers hold mu.
func (v *Verifier) versionBehind(n int64) error {
	if n >= v.newest.Version {
		return nil
	}
	return fmt.Errorf("%w: the organisation's root signed version %d of its rules and members, by an admin's checkpoint or its own signature, and this machine holds only %d: machines the relay renews are refused until it holds the newer one; %s", orghosted.ErrDelegation, v.newest.Version, n, keptBack)
}

// VersionBehind reports whether v holds a version of rules and members
// older than the newest it was shown.
func (v *Verifier) VersionBehind() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.hosted == nil {
		return false
	}
	h := v.hosted.Held()
	return h != nil && h.Number < v.newest.Version
}

// Behind is an error while v, or the access rules r it took, hold an older
// list of the root's than the newest v was shown: r's rules when r holds
// any, the version when v holds one.
func (v *Verifier) Behind(r *Rules) error {
	n := r.number(v.Root())
	v.mu.Lock()
	defer v.mu.Unlock()
	if n >= 0 {
		if err := v.rulesBehind(n); err != nil {
			return err
		}
	}
	if v.hosted != nil {
		if h := v.hosted.Held(); h != nil {
			return v.versionBehind(h.Number)
		}
	}
	return nil
}
