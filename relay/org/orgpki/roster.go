// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"slices"
	"strings"
	"time"
)

// RosterMachine is a live name of the issuer's roster: not revoked, its
// newest leaf unexpired. Key is that leaf's key (orglog.EncodeKey), ""
// when an earlier issuer signed it (it recorded no key): the
// machine renews within MachineLife, and its renewal records one.
type RosterMachine struct {
	Machine string
	Person  string // the leaf's person; "" for none (a token's: the owner's)
	Groups  []string
	Key     string
}

// Roster is the issuer's live names at now, by name.
func (i *Issuer) Roster(now time.Time) []RosterMachine {
	i.mu.Lock()
	defer i.mu.Unlock()
	var r []RosterMachine
	for name, n := range i.names {
		if n.revoked || len(n.serials) == 0 {
			continue
		}
		c := i.certs[n.serials[len(n.serials)-1]]
		if c == nil || !now.Before(c.notAfter) {
			continue
		}
		r = append(r, RosterMachine{Machine: name, Person: n.dev.Person, Groups: slices.Clone(n.groups), Key: c.pub})
	}
	slices.SortFunc(r, func(a, b RosterMachine) int { return strings.Compare(a.Machine, b.Machine) })
	return r
}
