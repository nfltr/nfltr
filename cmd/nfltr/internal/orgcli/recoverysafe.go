// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

// The recovery keys' way off the machine that made them. nfltr org init
// (a first nfltr login's too) names both files and asks once whether they
// are in a safe place; until the owner says yes, nfltr status, nfltr org
// status and the dashboard go on saying it, and nfltr org init asks again.
// The relay learns only the answer (orgpki.Status.RecoverySafe).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

// recoveryPlaces are where nfltr writes the recovery keys under home when
// no --recovery-out names a place, a login's before v2.1.145 included.
func recoveryPlaces(home string) []string {
	k, old := filepath.Join(home, "nfltr-recovery", recoveryFile), filepath.Join(home, "nfltr-org-recovery.key")
	return []string{k, k + ".2", old, old + ".2"}
}

// recoveryHere are the recovery key files still on this machine: those in
// nfltr's own places, and recOut's when it is under the home too.
func recoveryHere(recOut string, e env) []string {
	home := e.home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return nil
	}
	places := recoveryPlaces(home)
	if abs, err := filepath.Abs(recOut); err == nil && abs != places[0] && strings.HasPrefix(abs, home+string(filepath.Separator)) {
		places = append(places, abs, abs+".2")
	}
	var here []string
	for _, p := range places {
		for _, f := range []string{p, p + newFile} {
			if fileExists(f) {
				here = append(here, f)
			}
		}
	}
	return here
}

// askLater says how the owner's yes is given later.
const askLater = "When both recovery keys are in a safe place off this machine, run nfltr org init and say so. nfltr status and the dashboard remind you until then."

// forgetRecoverySafe takes back the owner's yes: it spoke for the recovery
// keys of before, and a new one (nfltr org recovery-key) is on this machine.
func forgetRecoverySafe(dir string) error {
	for _, f := range []string{orgissuer.RecoverySafeFile, checkedFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the note that the recovery keys are safe was not taken back: %w", err)
		}
	}
	return nil
}

// askRecoverySafe asks, at a terminal, whether both recovery keys are in a
// safe place, and keeps a yes; not while a file is still on this machine.
// again: a later nfltr org init, which names the files first.
func askRecoverySafe(recOut string, again bool, e env) error {
	if orgissuer.RecoverySafe(e.dir) {
		return nil
	}
	if e.confirm == nil || e.tty == nil || !e.tty() {
		fmt.Fprintln(e.stdout, askLater)
		return nil
	}
	if here := recoveryHere(recOut, e); again && len(here) > 0 {
		fmt.Fprintf(e.stdout, "Your recovery keys are still on this machine: %s\nMove them to a USB key or another offline place. If this machine is lost, your organisation does not come back without them.\n", strings.Join(here, " "))
	}
	yes, err := e.confirm("Are both recovery keys in a safe place off this machine? [y/N] ")
	if err != nil || !yes {
		fmt.Fprintln(e.stdout, askLater)
		return nil
	}
	if here := recoveryHere(recOut, e); len(here) > 0 {
		fmt.Fprintf(e.stdout, "Not yet: still on this machine: %s\n%s\n", strings.Join(here, " "), askLater)
		return nil
	}
	if err := noteRecoverySafe(e); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "Noted: both recovery keys are safe.")
	return nil
}

// RecoveryReminder is what nfltr status says on the machine of the root of
// the organisation in dir until its owner answered askRecoverySafe; "" else.
func RecoveryReminder(dir string) string {
	if !orgissuer.Exists(dir) || !orgissuer.RootHere(dir) || orgissuer.RecoverySafe(dir) {
		return ""
	}
	return "your organisation's two recovery keys are not in a safe place yet, as far as nfltr knows. If this machine is lost, the organisation does not come back without them: move both off this machine, then run nfltr org init and say so"
}

// AloneReminder is what the machine of the root says while it alone holds the
// organisation's root and its issuer and somebody else is in or invited: the
// recovery keys replace the root on the issuer's machine only, so a lost one
// takes the team with it. "" once the issuer runs on another machine.
func AloneReminder(dir string, now time.Time) string {
	if !orgissuer.Exists(dir) || !orgissuer.RootHere(dir) {
		return ""
	}
	v, err := readRoot(env{dir: dir})
	if err != nil || v.moved {
		return ""
	}
	r := rosterOf(v.entries, now)
	if len(r.Invites) == 0 && !slices.ContainsFunc(r.People, func(p personView) bool { return !p.Removed }) {
		return ""
	}
	return "only this machine holds your organisation's root and its issuer. If you lose it, everybody loses the organisation, and the two recovery keys do not bring it back on their own. Prepare for it now: on an admin's machine that stays on, run nfltr org move receive (it prints what to run here)"
}
