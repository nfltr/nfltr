// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package fleetcli is `nfltr machines` and `nfltr groups`: the account's
// machines, groups and reach rules over the accounts service's Fleet API
// (nfltr-relay's services/accounts dashboard_fleet.go), as an admin's or
// the owner's machine: its machine certificate for the relay (the relay
// asserts the machine to the service).
package fleetcli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/termtext"
)

// The Fleet API (accountswire.MachinesPath, ReachRulesPath); the relay's
// apex sends them to the accounts service.
const (
	machinesPath     = "/api/v1/dashboard/machines"
	machineCodesPath = machinesPath + "/codes"
)

type machine struct {
	ID    string `json:"id"`
	Group string `json:"group"`
	Name  string `json:"name"`
	Admin bool   `json:"admin,omitempty"`
	// Code and May are not the relay's: the code the machine joined the
	// organisation by and the powers its entry names, from the signed
	// member log this machine holds (orgcli.MachineScopes; nil May: the
	// log names no machine of this name).
	Code string   `json:"code,omitempty"`
	May  []string `json:"may,omitempty"`
}

type fleet struct {
	Machines []machine `json:"machines"`
}

func fleetOf(c fleetapi.Client) (fleet, error) {
	var f fleet
	err := c.Do(http.MethodGet, machinesPath, nil, &f)
	for i := range f.Machines {
		m := &f.Machines[i]
		m.ID, m.Name, m.Group = termtext.Safe(m.ID), fleetapi.MachineName(m.Name), termtext.Safe(m.Group)
	}
	return f, err
}

// machine is the account's machine arg names: the one whose id it is, else
// the one of that name. A name is its person's choice, and may be written
// as another machine's id. Two of that name are a SeveralMachines.
func (f fleet) machine(arg string) (machine, error) {
	i := slices.IndexFunc(f.Machines, func(m machine) bool { return m.ID == arg })
	if i < 0 {
		i = slices.IndexFunc(f.Machines, func(m machine) bool { return m.Name == arg })
	}
	if i >= 0 && f.Machines[i].ID != arg {
		var each []orgcli.OneOf
		for _, m := range f.Machines {
			if o := (orgcli.OneOf{ID: m.ID, Relay: m.Name}); m.Name == arg && !slices.Contains(each, o) {
				each = append(each, o)
			}
		}
		if len(each) > 1 {
			return machine{}, orgcli.SeveralMachines{Name: arg, Each: each}
		}
	}
	if i < 0 {
		return machine{}, fmt.Errorf("no machine %q in this account (nfltr machines lists them)", arg)
	}
	return f.Machines[i], nil
}

const machinesUsage = `nfltr machines — the account's machines (an admin's or the owner's machine)

Usage:
  nfltr machines add <name> [--group <groups>] [--may <powers>] [--uses <n>] [--ttl <time>] [--yes]
  nfltr machines codes [--json]
  nfltr machines cancel <code id>
  nfltr machines joined <name>
  nfltr machines [list] [--json]
  nfltr machines move <name> --group <groups>
  nfltr machines rename <machine> <new name>
  nfltr machines revoke <machine>

add, on a machine of the organisation that may add machines, prints one
code for a new machine: nfltr join there reads it (pasted, or from a
file), enrols that machine with the relay and joins it to the organisation
in --group (default all). The code is for that one name and one machine,
works for 15 minutes, and the machine it joins has no admin powers: it
uses and serves what the access rules allow. Each of these widens it, and asks once, naming what is
handed on (at a terminal, or with --yes): --may
approve,admin,enrol,manage-own (the machine may answer access requests,
administer the organisation, add machines, revoke your other machines:
name manage-own for a laptop or a phone of yours, not for a server or a CI
host), --uses <n> (the code joins n machines), --ttl <time> (it works
that long, at most 720h), and a name ending in * (a machine takes any name
that begins so: nfltr join --machine NAME). A code hands on at most what
the machine that makes it holds itself: a group it is not in or a power
it does not hold is refused before anything is made. A code for several
machines carries no relay enrolment: each machine signs in to the relay
first. On a machine with no organisation the code enrols with the relay
only, in the relay group --group (default: the account's); nfltr login
--code-file reads it too.
--review is still taken and does nothing: nfltr join reads what a code
makes of the machine from the organisation's signed member log.

codes lists the organisation's open codes: each one's id, the machine
that made it, the names, groups and powers it gives, how many machines
it still joins, and when it ends.

cancel <code id>, on the machine that made the code or an admin's, ends
it: no further machine joins with it (machines that joined before stay).
The id is the one codes lists and add printed; the code's text is not
needed. For a code a machine joined with already it says "code already
used" and the nfltr machines revoke that removes that machine.

joined <name> reads the organisation's member log: "<name> joined (person
P, groups G)" (exit 0), "<name> has not joined yet" (exit 3), or "<name>
was removed" (exit 4).

move <name> --group <groups>, on the machine that holds the organisation's
root, puts a machine of the organisation into these groups and no others,
by one signature of the root in the member log. The machine renews its
certificate into them by itself, and the one it had is refused. Where the
issuer's records and the member log name different groups (nfltr org status
says so), it ends that.

<machine> is a machine name or id. A machine has one name, at the relay
and in the organisation; for one that has two (it joined before v2.1.148,
or the organisation gave its name before) revoke takes either and shows
both, and asks when given the relay's, or an id. A name that fits two
machines revokes neither: revoke lists each with its id and the command
that revokes it. A machine's agents are
<machine id>-<service>; dial one as <machine name>.<service> from any
machine of the account, or as <service> on its own machine. Renaming a
machine changes what its name resolves to, not its id or open sessions;
revoking it cuts its sessions and refuses its key; on a machine of the
organisation (an admin's, or one of the same person's that may: it joined
by an invite, a sign-in or a phone's pairing, or its code named manage-own
or admin) it also revokes the machine's organisation certificate (on the
issuer's machine, a name the relay has no machine of,
or any name on your own relay: its organisation certificate alone), and
it prints what it ended.
`

// MachinesCmd is `nfltr machines`.
func MachinesCmd(args []string) int { return machinesRun(args, os.Getenv, os.Stdout, os.Stderr) }

func machinesRun(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	op := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		op, args = args[0], args[1:]
	}
	if op == "help" || len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, machinesUsage)
		return 0
	}
	switch op {
	case "add":
		return machinesAdd(args, getenv, stdout, stderr)
	case "cancel":
		return machinesCancel(args, stdout, stderr)
	case "codes":
		return machinesCodes(args, stdout, stderr)
	case "joined":
		return machinesJoined(args, stdout, stderr)
	case "move":
		return orgcli.MachinesMove(args)
	}
	want := map[string]int{"list": 0, "rename": 2, "revoke": 1}
	n, known := want[op]
	if op == "revoke" && len(args) == 1 && revokesSelf(args[0], "") {
		return refuseSelfRevoke(stderr, args[0])
	}
	if !known {
		cliutil.UnknownSubcommand(stderr, "machines", op, []string{"add", "cancel", "codes", "joined", "list", "move", "rename", "revoke"})
		return 2
	}
	asJSON := op == "list" && len(args) == 1 && args[0] == "--json"
	if len(args) != n && !asJSON {
		fmt.Fprint(stderr, machinesUsage)
		return 2
	}
	c, err := fleetapi.New(getenv)
	if err != nil {
		return fail(stderr, "machines", err)
	}
	f, err := fleetOf(c)
	var refused fleetapi.StatusError
	arg, orgOnly, unsure := "", false, false // the machine to revoke, as the organisation names it
	if op == "revoke" {
		arg = args[0]
	}
	if op == "revoke" && (err == nil || errors.As(err, &refused)) { // the relay answers
		org, only, nerr := otherName(stderr, f, arg)
		switch {
		case errors.As(nerr, new(notRevoked)):
			return fail(stderr, "machines revoke", nerr)
		case nerr != nil: // a relay that does not answer never keeps a stolen machine in
			fmt.Fprintf(stderr, "nfltr machines revoke: could not check whether %s has another name in the organisation (%v); revoking %s\n", arg, nerr, arg)
			unsure = true
		case org != "" && revokesSelf(org, ""), only && revokesSelf(arg, ""):
			return refuseSelfRevoke(stderr, arg)
		case org != "":
			arg = org
		}
		orgOnly = only
	}
	if op == "revoke" && c.OwnRelay && errors.As(err, &refused) && refused.Status == http.StatusNotFound {
		return revokedOrgOnly(stdout, stderr, arg, err) // your own relay: its key file's machines are not the API's
	}
	if op == "revoke" && errors.As(err, &refused) && refused.Status == http.StatusForbidden {
		// No admin task at the relay from this machine: its organisation's
		// member log decides whether it revokes the machine (its own
		// person's, with the power manage-own), and the relay refuses the
		// name once it holds the issuer's status listing it.
		return revokedOrgOnly(stdout, stderr, arg, err)
	}
	if err != nil {
		return fail(stderr, "machines", err)
	}
	if op == "list" {
		// What the organisation's signed member log (the copy this machine
		// holds) says each machine joined by: its code and its powers.
		scopes := machineScopes()
		for i, m := range f.Machines {
			if sc, ok := scopes[m.Name]; ok {
				f.Machines[i].Code, f.Machines[i].May = sc.Code, sc.May
				if f.Machines[i].May == nil {
					f.Machines[i].May = []string{}
				}
			}
		}
		if asJSON {
			return writeJSON(stdout, f.Machines)
		}
		w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tID\tGROUP\tADMIN\tCODE\tMAY")
		for _, m := range f.Machines {
			code, may := "-", "-"
			if _, ok := scopes[m.Name]; ok {
				may = mayCell(m.May)
				if m.Code != "" {
					code = m.Code
				}
			} else if scopes != nil {
				code, may = "?", "?"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\t%s\n", m.Name, m.ID, m.Group, m.Admin, code, may)
		}
		_ = w.Flush()
		fmt.Fprintln(stdout, adminWhy)
		if scopes != nil {
			fmt.Fprintln(stdout, scopeWhy)
		}
		return 0
	}
	if orgOnly {
		return revokedOrgOnly(stdout, stderr, arg, errors.New("ends with the organisation's new status"))
	}
	m, err := f.machine(args[0])
	id := m.ID
	if op == "revoke" && err == nil && revokesSelf(args[0], id) {
		return refuseSelfRevoke(stderr, args[0])
	}
	if _, many := errors.AsType[orgcli.SeveralMachines](err); many && op == "revoke" {
		return fail(stderr, "machines revoke", nothingRevoked(err))
	}
	if err != nil && op == "revoke" {
		if name, nerr := nameOfID(arg); nerr == nil && name != "" {
			arg = name // the issuer's machine: an id the relay does not list
		}
		return revokedOrgOnly(stdout, stderr, arg, err)
	}
	if err != nil {
		return fail(stderr, "machines", err)
	}
	p := machinesPath + "/" + url.PathEscape(id)
	switch op {
	case "rename":
		err = c.Do(http.MethodPost, p+"/rename", map[string]string{"name": args[1]}, nil)
	case "revoke":
		name, alone := m.Name, false // args[0] itself, when that is a name
		if arg != args[0] {
			name = arg // the organisation's: its log knows the machine by it
		} else if name != args[0] {
			if err := confirmID(id, name); err != nil {
				return fail(stderr, "machines revoke", err)
			}
			alone = apart(id, name)
		}
		if name == args[0] {
			err := namesAnother(id, name)
			if _, many := errors.AsType[orgcli.SeveralMachines](err); many { // the relay's word alone
				return fail(stderr, "machines revoke", nothingRevoked(err))
			}
			if err != nil {
				return fail(stderr, "machines revoke", fmt.Errorf("the organisation's issuer here was not read, so nothing was revoked: %w; run nfltr machines revoke %s again", err, name))
			}
		}
		orgName := name
		if alone {
			orgName = id // the organisation's name is another machine's
		}
		if refusesIssuer(stderr, id, orgName) {
			return 1
		}
		if err = c.Do(http.MethodDelete, p, nil, nil); err == nil && alone {
			fmt.Fprintf(stdout, "revoked %s (%s):\n%s\n  organisation certificate: none: %s in the organisation is another machine, and is not revoked\n", name, id, relayRevoked, name)
			return 0
		} else if err == nil {
			return revokedMachine(stdout, stderr, id, name, unsure)
		}
	}
	if err != nil {
		return fail(stderr, "machines "+op, err)
	}
	fmt.Fprintf(stdout, "%s %s: done\n", op, id)
	return 0
}

// adminWhy ends the listing: what ADMIN means (the relay's
// orgpeople.Admin; the rule "admin follows the person").
const adminWhy = "ADMIN true: its person is the owner or an admin, and the code it joined by named admin (nfltr machines add NAME --may admin); a machine linked to no person is not (nfltr up on it links one whose organisation certificate names its person)"

// scopeWhy ends the listing on a machine of an organisation: what CODE
// and MAY mean, and where the open codes are.
const scopeWhy = "CODE: the code the machine joined by (-: none); MAY: what it does for the organisation, as its code named (-: nothing; ?: the member log here names no such machine). Open codes: nfltr machines codes"

// MintCode mints a single-use enrolment code for a machine named name in
// group (the account's default group when empty) on the relay getenv
// names, as this machine (`nfltr-orch nodes add ssh` too).
func MintCode(getenv func(string) string, name, group string) (string, error) {
	c, err := fleetapi.New(getenv)
	if err != nil {
		return "", err
	}
	var out struct {
		Code string `json:"code"`
	}
	if err := c.Do(http.MethodPost, machineCodesPath, map[string]string{"name": name, "group": group}, &out); err != nil {
		return "", err
	}
	return out.Code, nil
}

func writeJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return 0
}

func fail(w io.Writer, what string, err error) int {
	fmt.Fprintf(w, "nfltr %s: %v\n", what, err)
	return 1
}

// MachinesHelpDoc is the registry help of `nfltr machines`.
func MachinesHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr machines [add|codes|cancel|list|move|rename|revoke] ...",
		Examples: []string{
			"nfltr machines                              List the account's machines",
			"nfltr machines rename box1 build-01         Rename a machine",
			"nfltr machines move build-01 --group ci     Put a machine in these groups only (on the root's machine)",
			"nfltr machines revoke build-01              Revoke a machine",
			"nfltr machines add box2 --group ci          One code for a new machine (nfltr join there); it has no admin powers",
			"nfltr machines add box3 --may admin         A code whose machine may administer the organisation (asks once)",
			"nfltr machines add 'ci-*' --group ci --uses 20 --ttl 24h   One code for 20 build hosts (nfltr join --machine NAME on each)",
			"nfltr machines codes                        The open codes; nfltr machines cancel <code id> ends one",
		},
		Footer: []string{"<machine> is a name or an id. Dial a machine's service as <machine name>.<service>, or <service> on the machine itself. Needs an admin's or the owner's machine (its certificate, else its key)."},
	}
}
