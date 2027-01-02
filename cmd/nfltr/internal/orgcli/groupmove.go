// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// A machine's groups and its removal, by the root: one entry of the member
// log, which the issuer follows (relay spec/onegroup/GroupIssuer.tla
// AppendEntry, Follow). nfltr machines move, nfltr org apply and nfltr access
// approve (a move or a revoke asked for on the dashboard) write it here, and
// nothing else does. In an organisation with no member log the root's order does it.

import (
	"cmp"
	"context"
	"crypto"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// machineAct is one act of the root on member m, whose newest certificate
// the organisation's status shows.
type machineAct struct {
	pins orgpki.Pins
	mb   orgenrol.Mailbox
	st   orgpki.Status
	m    orgpki.StatusMember
	log  *orglog.Log // nil: the organisation has none
	keys []string    // m's keys in the log
	in   []string    // m's groups there
}

func readMachineAct(ctx context.Context, mb orgenrol.Mailbox, pins orgpki.Pins, st orgpki.Status, m orgpki.StatusMember) (machineAct, error) {
	a := machineAct{pins: pins, mb: transportcli.DeclareOrg(mb, mailboxclient.ShareMember), st: st, m: m}
	err := untilLogged(ctx, func() (bool, error) {
		var err error
		if a.log, err = orgenrol.ReadLog(ctx, a.mb, pins.OrgID, pins.Root.PublicKey, 0); err != nil || a.log == nil {
			return true, err
		}
		a.keys, a.in = loggedAs(a.log.State(), m.Name)
		return len(a.keys) > 0 || m.Revoked, nil
	})
	return a, err
}

// loggedAs is the keys that the member log ls admits for the machine name, and
// its groups there.
func loggedAs(ls *orglog.State, name string) (keys, in []string) {
	for k, m := range ls.Machines {
		if _, ok := ls.Admits(k); ok && m.Machine == name {
			keys, in = append(keys, k), m.Groups
		}
	}
	return keys, in
}

// logBehind is how long the relay's copy of the member log may lack a machine
// its copy of the status names: the issuer puts them one after the other, a
// round of its service apart at most.
const logBehind = 15 * time.Second

// untilLogged reads the member log until read finds it level with the status
// (true). What still differs in a reading begun logBehind after the first that
// found it is no delay: nil too. The time runs from that reading's end, so a
// slow one never leaves its difference as the last word.
func untilLogged(ctx context.Context, read func() (level bool, err error)) error {
	for end := (time.Time{}); ; {
		began := time.Now()
		if level, err := read(); level || err != nil {
			return err
		}
		if end.IsZero() {
			end = time.Now().Add(logBehind)
		} else if began.After(end) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// move puts the machine into groups by the root's signature, asked for once.
// An error that is a refusal before it says that nothing was signed.
func (a machineAct) move(ctx context.Context, e env, groups []string, wait time.Duration) error {
	if err := a.movable(groups); err != nil {
		return err
	}
	root, err := a.root(e, fmt.Sprintf("move %s (serial %s) of organisation %s to groups %s", a.m.Name, a.m.Serial, a.pins.OrgID, strings.Join(groups, ",")))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if a.log == nil {
		order, err := orgpki.MoveOrder(a.pins, root, a.m.Name, a.m.Serial, groups, e.now())
		if err != nil {
			return err
		}
		return a.order(ctx, order, wait)
	}
	return a.write(ctx, e, root, wait, orglog.OpMachineMove, func(k string) any { return orglog.MachineMove{Key: k, Groups: groups} })
}

// movable is nil when the machine can be moved into groups.
func (a machineAct) movable(groups []string) error {
	in := a.m.Groups
	switch {
	case a.log != nil && len(a.keys) == 0:
		return fmt.Errorf("the member log does not hold %s, so its groups cannot change: nfltr machines revoke %s ends it, and nfltr machines add NAME --group %s lets it join again under a new name; %w", a.m.Name, a.m.Name, strings.Join(groups, ","), errUnsigned)
	case a.log != nil && !sameSet(a.in, a.m.Groups):
		in = nil // the two differ: a move into either ends it (logGaps)
	}
	if err := moveGroupsError(a.st, orgpki.StatusMember{Name: a.m.Name, Groups: in}, groups); err != nil {
		return fmt.Errorf("%w; %w", err, errUnsigned)
	}
	return nil
}

var errUnsigned = errors.New("nothing was signed")

// revoke ends the machine by the root's signature, asked for once.
func (a machineAct) revoke(ctx context.Context, e env, wait time.Duration) error {
	root, err := a.root(e, fmt.Sprintf("revoke %s (serial %s) of organisation %s", a.m.Name, a.m.Serial, a.pins.OrgID))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if len(a.keys) == 0 {
		order, err := orgpki.RevokeOrder(a.pins, root, a.m.Name, a.m.Serial, e.now())
		if err != nil {
			return err
		}
		return a.order(ctx, order, wait)
	}
	return a.write(ctx, e, root, wait, orglog.OpMachineRemove, func(k string) any { return orglog.MachineRemove{Key: k} })
}

// root opens the root for the machine's entries, each signed again at most
// twice where the log moved on meanwhile (orgenrol.Append).
func (a machineAct) root(e env, summary string) (batchSigner, error) {
	keys, err := rootKeysOf(a.pins.RootKind, e)
	if err != nil {
		return nil, err
	}
	return keys.OpenBatch(a.pins.RootLabel, a.pins.Root.PublicKey, summary, machineSigns(a.keys))
}

// machineSigns is the most signatures that one act on a machine with keys takes.
func machineSigns(keys []string) int { return 3 * max(len(keys), 1) }

func (a machineAct) order(ctx context.Context, o orgpki.SignedOrder, wait time.Duration) error {
	_, err := orgenrol.SendOrder(ctx, a.mb, a.pins.OrgID, o, wait)
	return notApplied(err)
}

func (a machineAct) write(ctx context.Context, e env, root crypto.Signer, wait time.Duration, op string, body func(key string) any) error {
	for _, k := range a.keys {
		if err := orgenrol.Append(ctx, a.mb, a.pins.OrgID, a.log, func(prev string, n uint64) ([]byte, error) {
			return orgpki.SignLogEntry(root, orgpki.LogID(a.log), prev, n, op, body(k), e.now())
		}, wait); err != nil {
			return notApplied(err)
		}
	}
	return nil
}

// notApplied: the root signed, and the issuer's yes did not come: it refused,
// or its answer was lost. The same command again finishes either.
func notApplied(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("the root signed, and the issuer has not confirmed it: %w (nfltr org status shows where it stands; the same command again finishes it)", err)
}

const machinesMoveUsage = "usage: nfltr machines move NAME --group GROUP[,GROUP]"

// MachinesMove is `nfltr machines move`: on the root's machine, a machine's
// groups from now.
func MachinesMove(args []string) int { return runMachinesMove(args, defaultEnv()) }

func runMachinesMove(args []string, e env) int {
	err := cmdMachinesMove(args, e)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintf(e.stderr, "nfltr machines move: %v\n", onMember(err, e))
	if _, ok := errors.AsType[usageError](err); ok {
		return 2
	}
	return 1
}

func cmdMachinesMove(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr machines move", flag.ContinueOnError)
	group := fs.String("group", "", "its `groups` from now, comma separated: all of them, those it keeps too")
	pos, err := parseArgs(fs, args, e)
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	if err != nil {
		return usageError{err}
	}
	groups := splitList(*group)
	if len(pos) != 1 || len(groups) == 0 {
		return usageError{errors.New(machinesMoveUsage)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), orgenrol.AnswerWait+30*time.Second)
	defer cancel()
	v, err := readAccess(ctx, e)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(v.st.Members, func(m orgpki.StatusMember) bool { return m.Name == pos[0] && !m.Revoked })
	if i < 0 {
		return fmt.Errorf("%s is not a machine of the organisation: nfltr org status lists them; %w", pos[0], errUnsigned)
	}
	a, err := readMachineAct(ctx, v.mb, v.pins, v.st, v.st.Members[i])
	if err != nil {
		return err
	}
	if err := a.move(ctx, e, groups, orgenrol.AnswerWait); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "moved %s to groups %s; it renews into them by itself. Next: nfltr access list shows what they may use\n", a.m.Name, strings.Join(groups, ","))
	return nil
}

// logGaps names each machine the issuer's records and the member log
// disagree on, with the command that ends it. Which groups are right only
// the owner knows, so both are named: a problem. A revoked machine is out
// already, and only what it signed in the log still counts: a warning.
func logGaps(gaps []orgpki.LogGap) (problems []error, warnings []string) {
	for _, g := range gaps {
		if g.Revoked {
			warnings = append(warnings, fmt.Sprintf("%s is revoked, and the member log still holds its key: run nfltr machines revoke %s on an admin's machine to finish it", g.Machine, g.Machine))
			continue
		}
		has, logged := cmp.Or(strings.Join(g.Groups, ","), "none"), cmp.Or(strings.Join(g.Logged, ","), "none")
		problems = append(problems, fmt.Errorf("%s is in groups %s in the issuer's records and in groups %s in the member log, so its certificate is not renewed: on the root's machine run nfltr machines move %s --group with the groups it should have (%s or %s)", g.Machine, has, logged, g.Machine, has, logged))
	}
	return problems, warnings
}
