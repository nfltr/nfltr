// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
)

// machinesCancel is `nfltr machines cancel CODE-ID`: the code of that id
// (nfltr machines codes lists it, nfltr machines add printed it) enrols
// no further machine (orgcli.CancelCode: a signed code-cancel entry of
// the member log, from the code's maker's or an admin's machine). The id
// is no secret; the code's text is never needed, and never an argument.
func machinesCancel(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && strings.HasPrefix(strings.TrimSpace(args[0]), orgcli.MachineCodePrefix) {
		fmt.Fprintln(stderr, "nfltr machines cancel: a code's text is never an argument (other users of this machine can read a command line), and cancel needs none: nfltr machines codes shows each open code's id, then nfltr machines cancel CODE-ID; nothing was changed")
		return 2
	}
	if len(args) != 1 || args[0] == "" || args[0][0] == '-' {
		fmt.Fprintln(stderr, "nfltr machines cancel: name the code by its id: nfltr machines codes shows each open code's id, then nfltr machines cancel CODE-ID; nothing was changed")
		return 2
	}
	done, err := orgcli.CancelCode(args[0], time.Now())
	var already orgcli.AlreadyCancelled
	switch {
	case errors.As(err, &already):
		fmt.Fprintf(stdout, "cancelled already: code %s joins no machine; for a new one: %s\n", done.ID, addAgain(done))
		return 0
	case errors.Is(err, orgcli.ErrCodeUsed):
		fmt.Fprintln(stderr, err)
		return 1
	case err != nil:
		return fail(stderr, "machines cancel", err)
	}
	fmt.Fprintln(stdout, cancelledLine(done))
	return 0
}

// addAgain is the command that makes a code like the cancelled one.
func addAgain(c orgcli.Cancelled) string {
	if len(c.Names) == 1 && c.Names[0] != "*" { // "*": a code for any name (nfltr org init's own, or one of an older nfltr)
		if strings.HasSuffix(c.Names[0], "*") {
			return "nfltr machines add '" + c.Names[0] + "'" // or the shell expands it
		}
		return "nfltr machines add " + c.Names[0]
	}
	return "nfltr machines add NAME"
}

// cancelledLine is cancel's success: what the code no longer does, the
// machines that joined with it before (they stay), and the next step.
func cancelledLine(c orgcli.Cancelled) string {
	if len(c.Joined) > 0 {
		return fmt.Sprintf("cancelled: code %s joins no further machine; %s joined with it before and stay (to remove one: nfltr machines revoke %s)", c.ID, strings.Join(c.Joined, ", "), c.Joined[0])
	}
	return fmt.Sprintf("cancelled: code %s joins no machine; for a new one: %s", c.ID, addAgain(c))
}

// machinesCodes is `nfltr machines codes [--json]`: the organisation's
// open codes, from its signed member log: each one's id, the machine
// that made it, what it enrols, how many machines it still joins, and
// when it ends.
func machinesCodes(args []string, stdout, stderr io.Writer) int {
	asJSON := len(args) == 1 && args[0] == "--json"
	if len(args) != 0 && !asJSON {
		fmt.Fprint(stderr, machinesUsage)
		return 2
	}
	rows, err := openCodes(time.Now())
	if err != nil {
		return fail(stderr, "machines codes", err)
	}
	if asJSON {
		return writeJSON(stdout, rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "no open codes; to add a machine: nfltr machines add NAME")
		return 0
	}
	w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "CODE\tMADE BY\tNAMES\tGROUPS\tMAY\tLEFT\tENDS")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", r.ID, r.Maker, strings.Join(r.Names, ","), strings.Join(r.Groups, ","), mayCell(r.May), r.Left, r.Expires.UTC().Format(time.RFC3339))
	}
	_ = w.Flush()
	fmt.Fprintln(stdout, "To end one: nfltr machines cancel CODE")
	return 0
}

// openCodes is orgcli.OpenCodes; tests replace it.
var openCodes = orgcli.OpenCodes

// mayCell is a listing's cell for powers: "-" for none.
func mayCell(may []string) string {
	if len(may) == 0 {
		return "-"
	}
	return strings.Join(may, ",")
}

// machinesJoined is `nfltr machines joined NAME`: whether a machine of
// that name joined the organisation (read-only, on a member machine).
// Exit 0 joined, 3 not yet, 4 joined and removed.
func machinesJoined(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || len(args[0]) == 0 || args[0][0] == '-' {
		fmt.Fprint(stderr, machinesUsage)
		return 2
	}
	name := args[0]
	st, what, err := orgcli.MachineJoined(name)
	if err != nil {
		return fail(stderr, "machines joined", err)
	}
	switch st {
	case orgcli.JoinedLive:
		fmt.Fprintf(stdout, "%s joined (%s)\n", name, what)
		return 0
	case orgcli.JoinedRemoved:
		fmt.Fprintf(stdout, "%s was removed\n", name)
		return 4
	}
	fmt.Fprintf(stdout, "%s has not joined yet\n", name)
	return 3
}
