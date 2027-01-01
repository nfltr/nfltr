// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// How many machines a member may have (relay
// spec/rootheld/MachineLimit.tla): a number in the rules the root signs,
// which the issuer holds a new machine to (orgpki checkRoom).

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

func cmdPeopleLimit(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr people limit", flag.ContinueOnError)
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return usageError{err}
	}
	n := -1
	if len(pos) == 1 {
		n, err = strconv.Atoi(pos[0])
	}
	if err != nil || n < 0 {
		return usageError{errors.New("usage: nfltr people limit N (how many machines each member may have; 0: as many as they like)")}
	}
	if _, err := readRoot(e); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), orgenrol.AnswerWait+30*time.Second)
	defer cancel()
	v, err := readAccess(ctx, e)
	if err != nil {
		return err
	}
	if v.policy.Machines == n {
		fmt.Fprintf(e.stdout, "%s already: nothing was signed\n", limitWords(n))
		return nil
	}
	p := v.policy
	p.Machines, p.Number = n, v.next
	root, done, err := openRulesKey(e, v, "Sign the rule that "+limitWords(n)+"?")
	if err != nil {
		return err
	}
	defer done()
	teststep.Here("people-limit/send")
	if err := sendRules(ctx, e, v, root, p, orgenrol.AnswerWait); err != nil {
		return err
	}
	redelegate(e, root)
	fmt.Fprintf(e.stdout, "Done: %s. Admins and you have no limit.\n", limitWords(n))
	if n == 0 {
		return nil
	}
	if sr, ok := v.mb.(statusReader); ok {
		if st, err := verifiedStatus(ctx, sr, v.pins); err == nil {
			if st.MachineLimit != n && copyCurrent(ctx, v, p.Number) {
				fmt.Fprintln(e.stderr, "The nfltr that runs the issuer is older than this limit and holds nobody to it yet: run nfltr update on the issuer's machine.")
			}
			for _, who := range st.People {
				if ms := liveOf(st, who.Email, e.now()); who.Role == orgpki.RoleMember && !who.Removed && len(ms) > n {
					fmt.Fprintf(e.stdout, "%s has %d (%s): they keep them, and add no more while they have %d or more. To end one: nfltr machines revoke %s\n", who.Email, len(ms), strings.Join(ms, ", "), n, ms[0])
				}
			}
		}
	}
	return nil
}

func limitWords(n int) string {
	switch n {
	case 0:
		return "a member may have as many machines as they like"
	case 1:
		return "a member may have 1 machine"
	}
	return fmt.Sprintf("a member may have up to %d machines", n)
}

// liveOf is the names of person's machines in st that still renew.
func liveOf(st orgpki.Status, person string, now time.Time) []string {
	var ms []string
	for _, m := range st.Members {
		if m.Person == person && !m.Revoked && orgpki.Renews(m.NotAfter, now) {
			ms = append(ms, m.Name)
		}
	}
	return ms
}

// checkRoom refuses a code for a machine of person that the issuer would
// refuse at the join, before anything is made: a courtesy, the issuer
// decides. A status that is not read or not the issuer's refuses nothing.
func (o *orgLink) checkRoom(person string, now time.Time) error {
	sr, ok := o.mb.(statusReader)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.wait/issuerTries+time.Second)
	defer cancel()
	st, err := verifiedStatus(ctx, sr, orgpki.Pins{OrgID: o.m.OrgID(), Root: o.root})
	if err != nil || st.MachineLimit == 0 || !slices.ContainsFunc(st.People, func(p orgpki.Person) bool { return p.Email == person && p.Role == orgpki.RoleMember }) {
		return nil
	}
	if ms := liveOf(st, person, now); len(ms) >= st.MachineLimit {
		return fmt.Errorf("%w: %s, and %s has %s: end one with nfltr machines revoke %s, or ask the organisation's owner for more (nfltr people limit %d); nothing was made",
			orgpki.ErrRefused, limitWords(st.MachineLimit), person, strings.Join(ms, ", "), ms[0], len(ms)+1)
	}
	return nil
}
