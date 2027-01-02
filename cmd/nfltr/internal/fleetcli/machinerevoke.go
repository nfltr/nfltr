// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

// nfltr machines revoke: one act ends every credential of the machine
// (relay spec/people/People.tla RevokeOne, RevokedNoLive):
// the relay credential here, the organisation certificate from any machine
// of the organisation, and the list of what was done and what is out of reach.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// revokeMachine and revokeName are orgcli's (a test's stand-ins).
var (
	revokeMachine = orgcli.RevokeMachine
	revokeName    = orgcli.RevokeName
	publishStatus = orgcli.PublishStatus
	awaitRevoked  = orgcli.AwaitRevoked
	checkRevoke   = orgcli.CheckRevoke
	namesOf       = orgcli.NamesOf
	namesAnother  = orgcli.NamesAnother
	nameOfID      = orgcli.NameOfID
	machineScopes = orgcli.MachineScopes
)

// refusesIssuer: relay machine id, named name, holds the
// organisation's issuer, so its revoke is refused before any change. When
// that cannot be told the revoke goes on, saying so: a relay or issuer
// that is off never keeps a stolen machine in.
func refusesIssuer(stderr io.Writer, id, name string) bool {
	err := checkRevoke(id, name)
	if errors.As(err, new(orgcli.HoldsIssuer)) {
		fail(stderr, "machines revoke", err)
		return true
	}
	if err != nil {
		fmt.Fprintf(stderr, "nfltr machines revoke: could not check that %s does not hold the organisation's issuer (%v); revoking it\n", name, err)
	}
	return false
}

// otherName is the organisation's name for the machine arg when the relay
// names it differently, "" when it has one name or arg is the
// organisation's own name for a machine. The relay says which of its
// machines is whose, so the two names are shown and confirmed before
// anything is revoked; where nothing can be asked, it says the command
// that names the machine. A name that fits several machines revokes none.
// orgOnly: arg is the organisation's name, and no machine of the relay's.
func otherName(stderr io.Writer, f fleet, arg string) (org string, orgOnly bool, err error) {
	n, two, err := namesOf(arg)
	if two && n.ByOrg { // the relay's own arg, a machine linked to no person, is another one
		if i := slices.IndexFunc(f.Machines, func(m machine) bool { return m.Name == arg && m.ID != n.ID }); i >= 0 {
			err = orgcli.SeveralMachines{Name: arg, Each: []orgcli.OneOf{{ID: f.Machines[i].ID, Relay: arg}, {ID: n.ID, Relay: n.Relay, Org: arg}}}
		}
	}
	if _, many := errors.AsType[orgcli.SeveralMachines](err); many {
		return "", false, nothingRevoked(err)
	}
	if err != nil || !two {
		return "", false, err
	}
	who := n.Org
	if n.Person != "" {
		who += ", " + n.Person + "'s machine"
	}
	if n.ByOrg {
		fmt.Fprintf(stderr, "nfltr machines revoke: %s is %s at the relay.\n", who, n.Relay)
		return "", true, nil
	}
	ok, err := confirmAt(fmt.Sprintf("%s is the relay's name for %s in the organisation. Revoke %s? [y/N] ", n.Relay, who, n.Org))
	if err != nil && arg == n.ID { // its name may fit another machine too
		return "", false, notRevoked{fmt.Errorf("%s is the relay's id for %s in the organisation: run nfltr machines revoke %s at a terminal, which asks; nothing was revoked", arg, who, arg)}
	}
	if err != nil {
		return "", false, notRevoked{fmt.Errorf("%s is the relay's name for %s in the organisation: run nfltr machines revoke %s; nothing was revoked", n.Relay, who, n.Org)}
	}
	if !ok {
		return "", false, notRevoked{errors.New("not confirmed; nothing was revoked")}
	}
	return n.Org, false, nil
}

// nothingRevoked ends a revoke by a name that fits several machines, err an
// orgcli.SeveralMachines.
func nothingRevoked(err error) error {
	return notRevoked{fmt.Errorf("%w\nnothing was revoked", err)}
}

// apart: relay machine id, given by its id and linked to no person, is named
// name, and the organisation's machine of that name is another one, which its
// revoke must leave.
func apart(id, name string) bool {
	n, two, err := namesOf(name)
	_, many := errors.AsType[orgcli.SeveralMachines](err)
	return many || two && n.ByOrg && n.ID != id
}

// confirmID asks before a machine named by its relay id is revoked, on a
// machine of an organisation: the name the revoke ends there is the relay's
// word alone.
func confirmID(id, name string) error {
	if machineScopes() == nil {
		return nil
	}
	ok, err := confirmAt(fmt.Sprintf("%s is the relay's id for %s. Revoke %s? [y/N] ", id, name, name))
	if err != nil {
		return fmt.Errorf("%s is the relay's id for %s: run nfltr machines revoke %s at a terminal, which asks; nothing was revoked", id, name, id)
	}
	if !ok {
		return errors.New("not confirmed; nothing was revoked")
	}
	return nil
}

// notRevoked ends a revoke before any change; any other error of
// otherName leaves the machine's one name as given.
type notRevoked struct{ error }

// revokeWait bounds how long a revoke where the issuer runs elsewhere
// waits for the relay to hold its status listing the name.
const revokeWait = 30 * time.Second

const relayRevoked = "  relay credential: revoked, its connections cut: its sessions through the relay and the nf1 addresses it served ended"

// revokedMachine prints what revoking relay machine id (named name) did,
// after the relay took it, and revokes its organisation name when this
// machine is in the organisation. It returns the exit status.
// unsure: whether the organisation calls it something else could not be
// checked, so no name found there is no end of it.
func revokedMachine(stdout, stderr io.Writer, id, name string, unsure bool) int {
	fmt.Fprintf(stdout, "revoked %s (%s):\n", name, id)
	fmt.Fprintln(stdout, relayRevoked)
	org, held, err := revokeMachine(id, name, time.Now())
	var already orgcli.AlreadyRevoked
	switch {
	case errors.As(err, &already):
		fmt.Fprintf(stdout, "  organisation certificate: %v\n", already)
	case err != nil:
		fmt.Fprintf(stdout, "  organisation certificate: NOT revoked: %v\n", err)
		return fail(stderr, "machines revoke", fmt.Errorf("the relay credential is revoked, the organisation certificate is not: %w; finish with `nfltr machines revoke %s` on this machine", err, name))
	case !held:
		fmt.Fprintln(stdout, "  organisation certificate: not revoked here: this machine is in no organisation; if "+name+" is in one, run `nfltr machines revoke "+name+"` on an admin's machine in its organisation")
	case org == "" && unsure:
		fmt.Fprintf(stdout, "  organisation certificate: NOT revoked: the organisation has no live machine %s, and whether it calls this one something else could not be checked\n", name)
		return fail(stderr, "machines revoke", fmt.Errorf("the relay credential is revoked; if this machine has another name in the organisation, that is not: nfltr org status on the issuer's machine lists the names, nfltr machines revoke NAME ends one"))
	case org == "":
		fmt.Fprintln(stdout, "  organisation certificate: none (no live name of the organisation is this machine)")
	default:
		orgRevoked(stdout, org)
	}
	fmt.Fprintln(stdout, "Out of reach: an address of it someone copied, or its address key copied to another machine: rotate the ones that matter (nfltr serve --new-address).")
	return 0
}

// revokedOrgOnly revokes organisation name name on the issuer's machine
// when the relay cannot (relayErr): it has no machine of it (a member
// enrolled with no relay machine, or one the relay removed already), or
// it is your own relay, whose machines are its key file's (nfltr relay
// machines revoke there), or this machine does no admin task there (403:
// the member log decides, its power manage-own or admin). Away from the issuer, or for a name the issuer
// has not, it is relayErr.
func revokedOrgOnly(stdout, stderr io.Writer, name string, relayErr error) int {
	if refusesIssuer(stderr, name, name) {
		return 1
	}
	held, err := revokeName(name, time.Now())
	var already orgcli.AlreadyRevoked
	switch {
	case errors.As(err, &already):
		fmt.Fprintln(stdout, already)
	case !held:
		return fail(stderr, "machines", relayErr)
	case err != nil && errors.Is(relayErr, fleetapi.ErrOwnRelay): // the relay refused nothing: only the organisation revokes there
		return fail(stderr, "machines revoke", err)
	case err != nil:
		return fail(stderr, "machines revoke", fmt.Errorf("%w; the organisation: %w", relayErr, err))
	default:
		if errors.Is(relayErr, fleetapi.ErrOwnRelay) {
			relayErr = errors.New("ends with the organisation's new status (your own relay keeps no machine list)")
		}
		if se, ok := errors.AsType[fleetapi.StatusError](relayErr); ok && se.Status == http.StatusForbidden {
			relayErr = errors.New("ends with the organisation's new status (this machine does no admin task at the relay itself)")
		}
		fmt.Fprintf(stdout, "revoked %s:\n  relay credential: %v\n", name, relayErr)
		orgRevoked(stdout, name)
	}
	// The relay applies the organisation's status before it answers the
	// put: once it did, the relay machines of the name are refused
	// (TestJourneyRevokeRefusesAtOnce), not when the issuer service puts it
	// later. Again on a re-run: a put that failed is made then.
	here, err := publishStatus(time.Now())
	if otherOrgOnRelay(stdout, name, err) {
		return 0
	}
	if err != nil {
		return fail(stderr, "machines revoke", fmt.Errorf("%s is revoked in the organisation, but its new status did not reach the relay (%w), so the relay may still accept %s's certificate: run nfltr machines revoke %s again", name, err, name, name))
	}
	if !here {
		// The issuer runs elsewhere: its service puts the status;
		// wait until the relay holds it.
		if err := awaitRevoked(name, revokeWait); otherOrgOnRelay(stdout, name, err) {
			return 0
		} else if err != nil {
			return fail(stderr, "machines revoke", fmt.Errorf("%s is revoked in the organisation, but the relay does not hold the issuer's status listing it yet (%w), so the relay may still accept %s's certificate: run nfltr machines revoke %s again", name, err, name, name))
		}
		fmt.Fprintf(stdout, "  relay: holds the issuer's status listing %s revoked: it refuses %s's certificate\n", name, name)
	}
	return 0
}

// otherOrgOnRelay says, for err an orgcli.OtherOrgOnRelay, what holds
// instead of the relay's refusal: a put or a wait again cannot pass (moat
// row 21; nfltr org init refuses such an organisation now).
func otherOrgOnRelay(stdout io.Writer, name string, err error) bool {
	var other orgcli.OtherOrgOnRelay
	if !errors.As(err, &other) {
		return false
	}
	fmt.Fprintf(stdout, "  relay: keeps no status of this organisation (%v), so it does not refuse %s's certificate itself; members refuse it by the CRL within seconds; for the relay to refuse it too, make a new organisation in its own relay account: nfltr org init signed in with that account (docs/guides/org-enrolment.md \"The vendor in its own relay account\")\n", other, name)
	return true
}

// orgRevoked prints the organisation half of a revocation of name.
func orgRevoked(stdout io.Writer, name string) {
	fmt.Fprintf(stdout, "  organisation certificate %s: revoked, in the issuer's new CRL: members end its sessions within seconds when the relay delivers the CRL, within %d minutes if it withholds the push, and within %d hour if it replays an older status (clients before v2.1.104: %d hours)\n", name, int(orgid.FollowEvery.Minutes()), int(orgid.RulesLife.Hours()), int(orgpki.CRLLife.Hours()))
	fmt.Fprintf(stdout, "  grants of %s: revoked with it\n", name)
}
