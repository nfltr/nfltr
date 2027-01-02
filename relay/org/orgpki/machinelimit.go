// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// ErrMachineLimit: a member has as many machines as the root's policy lets
// one have (orgid.Policy.Machines; relay spec/rootheld/MachineLimit.tla).
var ErrMachineLimit = errors.New("nothing was appended: end one with nfltr machines revoke NAME, or ask the organisation's owner for more (nfltr people limit N)")

// machineLimit is how many machines the root's policy lets a member have,
// 0 when it sets no number. Callers hold mu.
func (i *Issuer) machineLimit() int {
	if i.policy == nil {
		return 0
	}
	p, err := orgid.VerifyPolicy(*i.policy, i.root, i.orgID)
	if err != nil { // no policy of this root: TakePolicy and a rotation keep none
		return 0
	}
	return p.Machines
}

// checkRoom refuses the entry e, a redeem or a pair act, that would add a
// machine to a member who has as many as the policy says
// (MachineLimit.tla Refuse): before the append, so the code stays unspent.
// Every other entry passes: a renewal is none, and an invite's join is of
// a person with no machine. Callers hold mu.
func (i *Issuer) checkRoom(e *orglog.Entry, now time.Time) error {
	person := ""
	switch e.Op {
	case orglog.OpRedeem:
		c, _ := i.mlog.log.State().Code(e.By)
		person = c.Person
	case orglog.OpPair:
		var b orglog.Pair
		if json.Unmarshal(e.Body, &b) == nil {
			person = b.Act.Person
		}
	}
	if person == "" || person == OwnerPerson(i.orgID) { // the log refuses an entry of nobody's
		return nil
	}
	if p := i.roster.people[person]; p != nil && p.role == RoleAdmin {
		return nil
	}
	limit := i.machineLimit()
	if limit == 0 {
		return nil
	}
	if has := i.machinesOf(person, now); has >= limit {
		return fmt.Errorf("%s has %d machines, and a member may have %d: %w", person, has, limit, ErrMachineLimit)
	}
	return nil
}

// machinesOf counts the person's machines the log admits, without those
// whose certificate ended too long ago to renew. Callers hold mu.
func (i *Issuer) machinesOf(person string, now time.Time) int {
	st, count := i.mlog.log.State(), 0
	for key, m := range st.Machines {
		if m.Person != person {
			continue
		}
		if _, ok := st.Admits(key); !ok {
			continue
		}
		if n := i.names[m.Machine]; n != nil && len(n.serials) > 0 && !Renews(i.certs[n.serials[len(n.serials)-1]].notAfter, now) {
			continue
		}
		count++
	}
	return count
}
