// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
	"github.com/nfltr/nfltr/internal/platform/atomicfile"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// LogoutCmd is `nfltr logout`; yes: the person answered its question already.
func LogoutCmd(yes bool) int { return logoutRun(os.Getenv, yes, os.Stdout, os.Stderr) }

// logoutRun is spec/identity's Logout:
// the config forgets this machine's certificate, key and organisation
// membership. An admin machine first asks the relay for the account's
// admin machines and revokes itself; the last admin machine is refused
// (OperatorRemains). Any other certificate is only forgotten (the Fleet API
// takes only admin machines): a good one stays enrolled, and the command says
// how to revoke it. Guard: TestLogout.
//
// On the computer that runs its organisation it is SignOut.tla's: asked first
// (yes: answered), the last admin machine too, and the organisation is moved
// aside whole before the session ends, for the next sign-in to bring back.
// Guard: TestLogoutKeepsTheOrganisation.
func logoutRun(getenv func(string) string, yes bool, stdout, stderr io.Writer) int {
	cfgDir := filepath.Dir(cliconfig.ConfigPath())
	saved, err := machinecert.Load(cfgDir)
	if _, kerr := os.Lstat(machinecert.KeyPath(cfgDir)); err != nil && kerr == nil {
		// The key with no certificate: forget removes the key last, so a
		// logout it did not finish (interrupted) left it.
		fmt.Fprintln(stdout, "finishing a logout that was interrupted")
		return forget(cfgDir, stdout, stderr)
	}
	if err != nil {
		fmt.Fprintf(stdout, "nothing to log out: %s holds no machine certificate\n", cfgDir)
		if err := signedout.Refuse(cfgDir); err != nil {
			fmt.Fprintln(stdout, err)
		}
		return 0
	}
	refuse := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "nfltr logout: "+format+"; nothing was removed\n", a...)
		return 1
	}
	issuer := signedout.ServesIssuer(cfgDir)
	kept, kerr := signedout.Read(cfgDir)
	switch {
	case kerr != nil:
		return refuse("%v", kerr)
	case issuer && kept != nil:
		return refuse("this computer runs an organisation, and organisation %s is signed out on it too (%s): move the one it runs to another computer first (nfltr org move)", kept.Name, signedout.Dir(cfgDir))
	}
	r, _ := cliconfig.ResolveRelay(getenv)
	if machinecli.ForRelay(cmp.Or(r.Server, cliconfig.DefaultServer)) == nil {
		// Stricter than the model (which acts at the certificate's relay):
		// only the configured relay is asked which machines are admin.
		return refuse("the certificate is for the relay %s, and the config names another: nfltr login --relay back to it (or --reset for nfltr.xyz), then log out", saved.RelayHost)
	}
	if kept != nil { // a logout that stopped: the move is on the disk for good before the session ends
		if err := atomicfile.SyncDir(cfgDir); err != nil {
			return refuse("%v", err)
		}
	}
	who := fmt.Sprintf("%s (%s)", saved.Name, saved.MachineID)
	if machinecli.Copied() {
		if issuer {
			return refuse("this config was copied from another computer with the organisation it runs, and only one of the two may run it: if it is this one, nfltr login --replace gives it its own session, then log out")
		}
		// Its id is the original machine's, which keeps it: a revoke here would
		// cut that one too (spec/identity Logout on a copy).
		fmt.Fprintf(stdout, "this config was copied from another machine: %s stays enrolled there; only this copy is forgotten\n", who)
		machinecli.TraceLogout(machinecli.LogoutStep{Copied: true, Forgot: true})
		return forget(cfgDir, stdout, stderr)
	}
	c, err := fleetapi.New(getenv)
	if err != nil {
		return refuse("%v", err)
	}
	f, err := fleetOf(c)
	var se fleetapi.StatusError
	step := machinecli.LogoutStep{Forgot: true, Kept: issuer || kept != nil}
	var note signedout.Note
	if issuer { // before any change: what a sign-in brings it back by
		note = signedout.Note{Relay: saved.RelayHost, Time: time.Now().UTC()}
		note.Account, _, _ = signedout.Account(c) // not said: its organisation id alone says whose it is
	}
	keep := func() int {
		if !issuer {
			return 0
		}
		return keepOrg(cfgDir, note, yes, stdout, stderr)
	}
	switch {
	case err == nil:
		step.Operator, step.Other = true, f.otherAdmin(saved.MachineID)
		if !step.Other && !step.Kept {
			machinecli.TraceLogout(machinecli.LogoutStep{Operator: true})
			return refuse("%s is the account's last admin machine: enrol another of your machines first (nfltr machines add), then log out", saved.Name)
		}
		note.Machine = saved.Name
		if rc := keep(); rc != 0 {
			return rc
		}
		teststep.Here("logout/revoke")
		if err := c.Do(http.MethodDelete, machinesPath+"/"+url.PathEscape(saved.MachineID), nil, nil); err != nil {
			if step.Kept {
				fmt.Fprintf(stderr, "nfltr logout: your organisation is signed out, but %s is still enrolled at %s (%v): run nfltr logout again to finish\n", who, saved.RelayHost, err)
				return 1
			}
			return refuse("revoke %s: %v", who, err)
		}
		step.Revoked = true
		fmt.Fprintf(stdout, "revoked %s at %s\n", who, saved.RelayHost)
	case errors.As(err, &se) && se.Status == http.StatusUnauthorized:
		if rc := keep(); rc != 0 {
			return rc
		}
		fmt.Fprintf(stdout, "the relay no longer admits %s (revoked, replaced or expired)\n", who)
	case errors.As(err, &se) && se.Status == http.StatusForbidden:
		if rc := keep(); rc != 0 {
			return rc
		}
		fmt.Fprintf(stdout, "%s stays enrolled until an admin revokes it (nfltr people leave, before a logout, leaves an organisation by yourself): nfltr machines revoke %s on an admin's or the owner's machine, or the dashboard (Fleet)\n", who, saved.Name)
	case errors.As(err, &se) && se.Status == http.StatusNotFound && c.OwnRelay:
		if rc := keep(); rc != 0 {
			return rc
		}
		if step.Kept { // the account ends with its last machine: the code comes first
			fmt.Fprintf(stdout, "%s stays enrolled at your own relay. To sign in again, make a code there (nfltr relay machines code --data-dir <its data dir> --name %s --account %s), then revoke the old enrolment (nfltr relay machines revoke --data-dir <its data dir> %s), and give the code to nfltr login --code-file\n", who, saved.Name, cmp.Or(note.Account, saved.MachineID), saved.MachineID)
			break
		}
		fmt.Fprintf(stdout, "%s stays enrolled at your own relay until revoked there: nfltr relay machines revoke --data-dir <its data dir> %s\n", who, saved.MachineID)
	default:
		return refuse("the relay did not say whether %s is its last admin machine: %v", who, err)
	}
	machinecli.TraceLogout(step)
	teststep.Here("logout/forget")
	rc := forget(cfgDir, stdout, stderr)
	if rc == 0 && step.Kept {
		fmt.Fprintln(stdout, "You are signed out. Your organisation and its keys stay on this computer, stopped: nfltr login goes on with it.")
	}
	return rc
}

// The seams of keepOrg: tests replace them.
var (
	logoutPause = agentsvc.Pause
	logoutWait  = 30 * time.Second // for the service to end (launchd kills it after 20 s)
)

// keepOrg asks the question (yes: it was answered), stops the service and moves
// the organisation aside. 0: it is signed out; else nothing changed, and it
// says why.
func keepOrg(cfgDir string, note signedout.Note, yes bool, stdout, stderr io.Writer) int {
	refuse := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "nfltr logout: "+format+"; nothing was changed\n", a...)
		return 1
	}
	others, err := signedout.Others(cfgDir, time.Now())
	if err != nil {
		return refuse("your organisation's log was not read (%v): nfltr org status says more", err)
	}
	fmt.Fprintln(stdout, questionOf(others))
	if !yes {
		switch ok, err := confirmAt("Sign out? [y/N] "); {
		case err != nil:
			return refuse("it needs your answer (%v): run it in a terminal, or nfltr logout --yes", err)
		case !ok:
			return refuse("you are still signed in")
		}
	}
	upFile, start, err := logoutPause()
	if err != nil {
		return refuse("the nfltr service did not stop (%v): nfltr daemon uninstall, then nfltr logout again", err)
	}
	note.UpFile, note.Service = upFile, upFile != ""
	ctx, cancel := context.WithTimeout(context.Background(), logoutWait)
	defer cancel()
	switch err := signedout.Keep(ctx, cfgDir, note); {
	case errors.Is(err, atomicfile.ErrDirNotSynced): // moved, but a power cut may undo it: the session stays until a logout finds it moved for good
		return refuse("the disk did not take the change for good (%v): run nfltr logout again", err)
	case errors.Is(err, signedout.ErrServing):
		start()
		return refuse("another nfltr on this computer still runs your organisation: end the nfltr up in its terminal (or: sudo nfltr daemon uninstall --system), then nfltr logout again")
	case err != nil:
		start()
		return refuse("%v", err)
	}
	return 0
}

// questionOf is what the person is told before a sign-out that stops an
// organisation: what stops, and what others, who are in it, lose meanwhile.
func questionOf(others []string) string {
	q := "Signing out stops your links and your inbox for others until you sign in again.\nYour organisation and its keys stay on this computer; nfltr login goes on with it."
	if len(others) > 0 {
		q += "\nAlso in your organisation: " + strings.Join(others, ", ") + ". Until you sign in again, new machines cannot join, renewals and removals wait, and within an hour its machines no longer reach each other. They get back in by themselves once you sign in again, for up to 90 days.\nTo have it go on without this computer, move it to another one instead: nfltr org move."
	}
	return q
}

// otherAdmin: the account has an admin machine besides id.
func (f fleet) otherAdmin(id string) bool {
	for _, m := range f.Machines {
		if m.Admin && m.ID != id {
			return true
		}
	}
	return false
}

// forgetPaths are the machine's files forget removes, in its order: the
// certificate first and the key last, so a logout interrupted in between
// leaves the key alone with no certificate, which logout again finishes.
func forgetPaths(dir string) []string {
	return []string{machinecert.CertPath(dir), orgid.Dir(dir), filepath.Join(dir, machinecli.HostFile), machinecert.KeyPath(dir)}
}

// logoutStopService stops and removes this machine's nfltr service
// (agentsvc.Uninstall); tests replace it.
var logoutStopService = agentsvc.Uninstall

// logoutRename and logoutRemoveAll are forget's two steps on the disk; a
// test writes between them, or fails one.
var (
	logoutRename    = os.Rename
	logoutRemoveAll = os.RemoveAll
)

// forget removes the machine's pair and organisation membership from dir,
// naming each path it removed. This machine's service goes first: it runs
// on them, and wrote into org/machine while it was removed. It stops at the
// first path it cannot remove, so the key, the last, is still there for
// logout again to finish.
func forget(dir string, stdout, stderr io.Writer) int {
	if err := logoutStopService(stdout); err != nil {
		fmt.Fprintf(stderr, "nfltr logout: this machine's nfltr service runs on its certificate and did not stop (%v): nfltr daemon uninstall, then nfltr logout again; nothing was removed\n", err)
		return 1
	}
	machinecli.Forget()
	for _, p := range forgetPaths(dir) {
		remove := logoutRemoveAll
		if p == orgid.Dir(dir) {
			remove = removeMembership
		}
		found, err := removed(p, remove)
		if err != nil {
			fmt.Fprintf(stderr, "nfltr logout: %v; the rest is kept: end any nfltr still running on this machine, then nfltr logout again finishes\n", err)
			return 1
		}
		if found {
			fmt.Fprintf(stdout, "removed %s\n", p)
		}
	}
	return 0
}

// Forget is forget for this machine, once its removal from the organisation
// ended its enrolment (nfltr people leave).
func Forget(stdout, stderr io.Writer) int {
	return forget(filepath.Dir(cliconfig.ConfigPath()), stdout, stderr)
}

// removed runs remove on p when it, or what an interrupted logout moved
// aside of it, is there.
func removed(p string, remove func(string) error) (found bool, err error) {
	_, err = os.Lstat(p)
	_, aerr := os.Lstat(p + asideExt)
	if err != nil && aerr != nil {
		return false, nil
	}
	teststep.Here("logout/remove-" + filepath.Base(p))
	return true, remove(p)
}

// asideExt ends the name org/machine is moved to before it is removed.
const asideExt = ".removed"

// removeMembership removes org/machine, which an nfltr serve, up or forward
// in a terminal may still write into: one rename takes it from that
// process, whose next write finds no directory, and none makes it again
// (only a join does). What it had already begun may still land in the
// directory moved aside, so that is removed twice.
func removeMembership(p string) error {
	aside := p + asideExt
	if err := logoutRemoveAll(aside); err != nil { // an interrupted logout's
		return err
	}
	if err := logoutRename(p, aside); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	teststep.Here("logout/remove-" + filepath.Base(aside))
	if logoutRemoveAll(aside) == nil {
		return nil
	}
	return logoutRemoveAll(aside)
}

// UndoEnrol revokes at the relay the enrolment a join made a moment ago,
// which the organisation's issuer then refused, and forgets this
// machine's certificate and key: a refused join leaves nothing, neither
// an admin machine in the account nor a name it never joined with
// (a Windows laptop, 2026-12-13). It returns the machine's name; on an error nothing is
// forgotten, and the error names the revoke an admin runs.
func UndoEnrol(getenv func(string) string) (string, error) {
	cfgDir := filepath.Dir(cliconfig.ConfigPath())
	saved, err := machinecert.Load(cfgDir)
	if err != nil {
		return "", err
	}
	c, err := fleetapi.New(getenv)
	if err == nil {
		teststep.Here("join/undo-revoke")
		err = c.Do(http.MethodDelete, machinesPath+"/"+url.PathEscape(saved.MachineID), nil, nil)
	}
	if err != nil {
		return saved.Name, fmt.Errorf("%s stays enrolled at the relay (%v): on an admin's machine, nfltr machines revoke %s", saved.Name, err, saved.Name)
	}
	machinecli.Forget()
	for _, p := range []string{machinecert.CertPath(cfgDir), filepath.Join(cfgDir, machinecli.HostFile), machinecert.KeyPath(cfgDir)} {
		if err := os.RemoveAll(p); err != nil {
			return saved.Name, err
		}
	}
	return saved.Name, nil
}
