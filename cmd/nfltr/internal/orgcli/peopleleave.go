// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// nfltr people leave: a member leaves by themselves, on one of their machines
// (relay spec/rootheld/Leave.tla). It removes each other machine of theirs
// from the member log, this one last, and then this machine's enrolment. Each
// removal is the entry every release takes (orglog OpMachineRemove), so there
// is no entry of a leave. Run again after any stop, it finishes: while a
// machine of theirs is admitted, this one is, and holds its files.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/relay/client/mailboxclient"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// errNotOnThisHead: an entry its signer does not sign on the log's newer
// head (appendSigned).
var errNotOnThisHead = errors.New("the member log moved")

func cmdPeopleLeave(args []string, e env) error {
	fs := flag.NewFlagSet("nfltr people leave", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "leave without asking (scripts)")
	pos, err := parseArgs(fs, args, e)
	if err != nil {
		return usageError{err}
	}
	if len(pos) != 0 {
		return usageError{errors.New("usage: nfltr people leave [--yes] (you leave yourself; the owner or an admin removes somebody else: nfltr people remove EMAIL)")}
	}
	if onRootMachine(e) {
		return errors.New("this machine holds the organisation's issuer, so it cannot leave: move that first (nfltr org move receive on the machine that takes it, then nfltr org move send and nfltr org move finish here), then run nfltr people leave again; the owner never leaves; nothing was changed")
	}
	m, err := orgmachine.Open(filepath.Join(e.dir, "machine"))
	if err != nil {
		return errors.New("this machine is in no organisation, so there is none to leave: run nfltr people leave on a machine of yours that is (nfltr org status says so there)")
	}
	if !m.HoldsLog() {
		return errors.New("this machine holds no member log of its organisation, so it cannot sign that it leaves: ask the owner or an admin to run nfltr people remove with your address; nothing was changed")
	}
	o, err := linkOf(e, m)
	if _, out := errors.AsType[notAdmitted](err); out { // a run before removed it and lost the answer, or an admin did
		return leftBefore(e, m.OrgID())
	}
	if err != nil {
		if refusedHere(err) {
			return errors.New("the relay admits this machine no more, so it is out already, by a leave that was stopped or by an admin: nfltr logout removes what is left of it here")
		}
		return err
	}
	st := o.l.State()
	me := st.Machines[o.id]
	if err := mayLeave(e, st, m.OrgID(), o.id); err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	others := o.others(me.Person)
	if !*yes {
		what := "this machine (" + me.Machine + ")"
		if len(others) > 0 {
			what = "every machine of yours (" + strings.Join(machineNames(others), ", ") + " and this one, " + me.Machine + ")"
		}
		if e.confirm == nil {
			return errors.New("no terminal is attached to confirm that you leave: run it at a terminal, or add --yes; nothing was changed")
		}
		ok, err := e.confirm(fmt.Sprintf("Leave organisation %s with %s? They reach nothing in it afterwards, and nothing in it reaches them. [y/N] ", m.OrgID(), what))
		if err != nil {
			return fmt.Errorf("%w: run it at a terminal, or add --yes; nothing was changed", err)
		}
		if !ok {
			return errors.New("you did not leave; nothing was changed")
		}
	}
	again := "you have not left yet: run nfltr people leave again on this machine, which finishes it"
	for {
		for _, lm := range o.others(me.Person) {
			teststep.Here("people-leave/other")
			if err := o.append(orglog.OpMachineRemove, orglog.MachineRemove{Key: lm.Key}, e.now()); err != nil && !o.removed(lm.Key) {
				return fmt.Errorf("the removal of %s: %w; %s", lm.Machine, err, again)
			}
			fmt.Fprintf(e.stdout, "%s is out\n", lm.Machine)
		}
		teststep.Here("people-leave/self")
		// Itself only on a head at which no other is left (Leave.tla
		// RemoveSelf, mutant resign-blind): a code of theirs may have added one.
		// And only if they may still leave: somebody else may have made a code
		// for them that the log read above did not hold (owner-code-unseen).
		org := orgpki.LogID(o.l)
		var stays error
		err := o.appendSigned(func(prev string, n uint64) ([]byte, error) {
			if len(o.others(me.Person)) > 0 {
				return nil, errNotOnThisHead
			}
			if stays = mayLeave(e, o.l.State(), m.OrgID(), o.id); stays != nil {
				return nil, errNotOnThisHead
			}
			return orgpki.SignLogEntry(o.key, org, prev, n, orglog.OpMachineRemove, orglog.MachineRemove{Key: o.id}, e.now())
		})
		if stays != nil {
			return fmt.Errorf("%w; this machine is not out yet", stays)
		}
		if errors.Is(err, errNotOnThisHead) {
			continue
		}
		// The relay ends a removed machine's credential as it takes the
		// issuer's status, often before the issuer's answer is read.
		if err != nil && !o.removed(o.id) && !o.endedAtRelay() {
			return fmt.Errorf("the removal of this machine: %w; %s", err, again)
		}
		break
	}
	fmt.Fprintf(e.stdout, "%s is out\n", me.Machine)
	teststep.Here("people-leave/forget")
	if err := forgetHere(e); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "You left organisation %s. Members refuse your machines as they learn it, within seconds when the relay delivers it.\n", m.OrgID())
	if len(others) > 0 {
		fmt.Fprintf(e.stdout, "Next: nfltr logout on %s, which removes what is left of the organisation there.\n", strings.Join(machineNames(others), " and "))
	}
	fmt.Fprintf(e.stdout, "To come back, ask its owner for a new invite: nfltr people invite %s\n", me.Person)
	return nil
}

// leftBefore finishes a leave whose last removal the log holds already.
func leftBefore(e env, org string) error {
	fmt.Fprintf(e.stdout, "this machine is out of organisation %s already: removing what is left of it here\n", org)
	return forgetHere(e)
}

func forgetHere(e env) error {
	if e.forget == nil {
		return nil
	}
	if e.forget(e.stdout, e.stderr) != 0 {
		return errors.New("you left the organisation, and its files are still on this machine: nfltr logout removes them")
	}
	return nil
}

// endedAtRelay: the relay refuses this machine's credential.
func (o *orgLink) endedAtRelay() bool {
	ctx, cancel := context.WithTimeout(context.Background(), o.wait/issuerTries+time.Second)
	defer cancel()
	_, err := orgenrol.ReadLog(ctx, o.mb, o.m.OrgID(), o.root.PublicKey, o.wait/issuerTries)
	return refusedHere(err)
}

// refusedHere: err is the relay's refusal of this machine's credential.
func refusedHere(err error) bool {
	e, ok := errors.AsType[*mailboxclient.Error](err)
	return ok && e.HTTPStatus == http.StatusUnauthorized
}

// others is the person's machines in the log besides this one, by name.
func (o *orgLink) others(person string) []orglog.Machine {
	return slices.DeleteFunc(personsMachines(o.l.State(), person), func(m orglog.Machine) bool { return m.Key == o.id })
}

func machineNames(ms []orglog.Machine) []string {
	var names []string
	for _, m := range ms {
		names = append(names, m.Machine)
	}
	return names
}

// mayLeave refuses, before anything is removed and again on the head the last
// removal is signed on, a leave that this machine
// could not finish or that would leave something of the person's behind: an
// approver key that still approves, or a code or an invite somebody else made
// for them, which would bring a machine back.
func mayLeave(e env, st *orglog.State, org, id string) error {
	me := st.Machines[id]
	if me.Person == "" || me.Person == orgpki.OwnerPerson(org) {
		return fmt.Errorf("%s is a machine of the organisation's owner, who never leaves: to take this machine out, run nfltr machines revoke %s on another machine of the owner's", me.Machine, me.Machine)
	}
	for _, a := range st.Admins {
		if a.Person == me.Person {
			return fmt.Errorf("you are an admin of the organisation: ask its owner to run nfltr people set %s member first, then run nfltr people leave again", me.Person)
		}
	}
	for _, lm := range personsMachines(st, me.Person) {
		if lm.Key != id && st.CheckRemove(id, lm.Key) != nil {
			on := "a machine of yours that may"
			for _, x := range personsMachines(st, me.Person) {
				if x.Can(orglog.MayManageOwn) || x.Can(orglog.MayAdmin) {
					on = x.Machine
					break
				}
			}
			return fmt.Errorf("this machine may not remove your other machines (%s among them): run nfltr people leave on %s, or %w", lm.Machine, on, askAdmin(st, org, "ask for nfltr people remove "+me.Person))
		}
	}
	left := ""
	for _, k := range st.ApproverKeys {
		if k.Person == me.Person && !st.Removed[k.Key] {
			left = "a phone or a passkey of yours still approves access"
		}
	}
	if len(st.OpenInvites(me.Person, e.now())) > 0 {
		left = "an invite for you is still open"
	}
	for _, c := range st.Codes() {
		if maker, mine := st.Machines[c.Maker]; c.Person == me.Person && c.Left() > 0 && e.now().Before(c.Expires) && !(mine && maker.Person == me.Person) {
			left = "a code somebody else made for a machine of yours is still open"
		}
	}
	if left != "" {
		return fmt.Errorf("%s, and it would outlive your leaving: %w, who runs nfltr people remove %s, which ends that too", left, askAdmin(st, org, ""), me.Person)
	}
	return nil
}
