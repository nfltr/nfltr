// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/proxyurl"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/orglog"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
	"github.com/nfltr/nfltr/relaycore/core/identity"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetapi"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/teststep"
)

// joinLogin is orgcli.JoinLogin; tests stub the organisation's join.
var joinLogin = orgcli.JoinLogin

// prepareReplace is orgcli.PrepareReplace; tests stub it.
var prepareReplace = orgcli.PrepareReplace

// ownRelay is the relay of one's own a machine with code m signs in to:
// the code's, else the saved one; "" is nfltr.xyz, whose sign-in is the
// browser's.
func ownRelay(m orgcli.MachineCode) string {
	relay := cmp.Or(m.Relay, os.Getenv("NFLTR_SERVER"), os.Getenv("NFLTR_PROXY_URL"))
	if relay == "" || proxyurl.IsHostedRelay(relay) {
		return ""
	}
	return relay
}

// needsRelayCode refuses an organisation's code on a machine with no
// account at relay, a relay of one's own: only the relay's own code signs
// it in there. name is the machine's ("" or ending in *: not said yet).
func needsRelayCode(relay, name string) error {
	if name == "" || strings.HasSuffix(name, "*") {
		name = "NAME"
	}
	return fmt.Errorf("this machine has no account at its relay yet, and the code carries no enrolment there: on relay %s run: nfltr relay machines code --data-dir <its data dir> --name %s --account <a machine of the organisation>; here run nfltr join with the code it prints, then nfltr join again with this one; nothing was changed", relay, name)
}

// JoinMachineCode is nfltr join with a machine code (nfltr machines
// add's): this machine enrols with the relay by the code's
// enrolment code (at the code's relay, which is then saved, when it names
// one), then joins the organisation with its join bundle. A machine that
// holds a relay certificate already keeps it and only joins. On a machine
// that holds an organisation of one (nfltr login's), the join replaces it
// (orgcli.PrepareReplace: asked, or replaceOrg) and the code's relay
// enrolment moves the machine to the code's account.
func JoinMachineCode(text []byte, replaceOrg bool, machine string, stdout, stderr io.Writer) error {
	return joinMachineCode(text, replaceOrg, machine, true, stdout, stderr)
}

// EnrolRelayCode enrols this machine at a relay by the relay code of an
// invite, which joins it to an organisation next: none is made or offered
// here.
func EnrolRelayCode(text []byte, machine string, stderr io.Writer) error {
	return joinMachineCode(text, false, machine, false, io.Discard, stderr)
}

// nameJoins refuses a --machine name (machine; "": none) that code m
// cannot be for, before the relay enrols or signs in anything; cmd is the
// command to run again. The name in an organisation code's text is a hint,
// enough for that: the signed code entry decides at the join (orgcli:
// reviewCode).
func nameJoins(m orgcli.MachineCode, machine, cmd string) error {
	hint := orgcli.JoinName(m.Join)
	switch {
	case machine != "" && m.Join == nil && m.Relay == "" && machine != m.Name:
		return fmt.Errorf("--machine names this machine with a relay's code (nfltr-relay machines code); this code carries its machine's name (nfltr machines add NAME made it): run %s without --machine; nothing was changed", cmd)
	case machine != "" && m.Join != nil && !strings.HasSuffix(hint, "*") && machine != hint:
		return fmt.Errorf("--machine %s: this code is for the one machine name %s (nfltr machines add %s made it): run %s without --machine; nothing was changed", machine, hint, hint, cmd)
	case machine != "" && m.Join != nil && !orglog.MatchName([]string{hint}, machine):
		return fmt.Errorf("--machine %s: this code is for machines named %s: run %s --machine NAME with a name that begins so; nothing was changed", machine, hint, cmd)
	}
	return nil
}

func joinMachineCode(text []byte, replaceOrg bool, machine string, offer bool, stdout, stderr io.Writer) error {
	m, err := orgcli.ParseMachineCode(text)
	if err != nil {
		return err
	}
	// A typo in the organisation's half is refused before the relay
	// enrolment, which spends the relay's code (no half-joined machine).
	if m.Join != nil && orgcli.CheckJoinBundle(m.Join) != nil {
		return errors.New("the code's organisation part is damaged (a typo?): paste the whole code nfltr machines add printed; nothing was changed")
	}
	if err := nameJoins(m, machine, "nfltr join"); err != nil {
		return err
	}
	if err := cliutil.RefusePlaintext(cmp.Or(m.Proxy, os.Getenv("NFLTR_PROXY_URL")), true); err != nil {
		return err
	}
	hint := orgcli.JoinName(m.Join)
	if machine != "" && m.Join != nil {
		m.Join = orgcli.JoinAs(m.Join, machine)
	}
	cfg := cliconfig.LoadConfig()
	if m.IsRelayLink() {
		return joinSignIn(cfg, m, machine, stdout, stderr)
	}
	if m.Relay != "" && machinecli.HoldsCertificate() && cfg.Server != m.Relay && machinecli.HeldRelay() == machinecert.RelayHost(m.Relay) {
		// The relay enrolled this machine by the code and the join stopped
		// before it saved the relay (interrupted): save it now and go on
		// (TestJoinCodeAgainAfterTheRelaySaveWasInterrupted).
		cfg.Server, cfg.ProxyURL, cfg.RelayCertSHA256 = m.Relay, m.Proxy, m.Pin
		if rc := saveRelayConfig(cfg, fmt.Sprintf("Relay %s saved", m.Relay)); rc != 0 {
			return errors.New("the relay enrolled this machine, its address is not saved (above): run nfltr join again with the same code")
		}
		_ = os.Setenv("NFLTR_SERVER", m.Relay)
		_ = os.Setenv("NFLTR_PROXY_URL", m.Proxy)
		_ = os.Setenv(relaytrust.PinEnv, m.Pin)
	}
	if m.Relay != "" && machinecli.HoldsCertificate() && cfg.Server != m.Relay {
		return fmt.Errorf("this machine is enrolled at another relay (%s), the code is for %s: one relay per machine; nothing was changed", orDefaultRelay(cfg.Server), m.Relay)
	}
	if !machinecli.HoldsCertificate() && m.Code == "" {
		if relay := ownRelay(m); relay != "" {
			return needsRelayCode(relay, cmp.Or(machine, hint))
		}
		return errors.New("this machine has no relay account yet, and the code carries no relay enrolment (its relay mints none for nfltr machines add): run nfltr login --join - and paste the same code (it signs this machine in, then joins; it makes no organisation of one), while the code lasts")
	}
	// fresh: no relay enrolment before this join, so one an issuer's
	// refusal leaves is this join's alone, to undo (refusedJoin).
	fresh := !machinecli.HoldsCertificate()
	replacing, enrolAgain := false, false
	if m.Join != nil && machinecli.HoldsCertificate() {
		var err error
		if replacing, enrolAgain, err = prepareReplace(m.Join, replaceOrg, stdout, stderr); err != nil {
			return err
		}
	}
	// A relay enrolment under another name, left by a join whose
	// organisation part was refused (an expired code), and no organisation
	// here: the code's relay part enrols this machine again under the
	// code's name, or the relay's name and the organisation's would differ
	// (TestJoinCodeForAnotherNameEnrolsAgain). A refused enrolment keeps
	// the one held.
	again := replacing && enrolAgain && m.Code != ""
	if name := orgcli.JoinName(m.Join); m.Code != "" && name != "" && machinecli.HoldsCertificate() &&
		!orgcli.OnThisMachine() && cfg.Server == m.Relay && machinecli.HeldName() != name {
		fmt.Fprintf(stderr, "This machine is enrolled at the relay as %s by a join that did not finish; enrolling it as %s.\n", machinecli.HeldName(), name)
		again = true
	}
	// A machine in no organisation signed in to a relay account that does
	// not hold the code's (nfltr login --no-org in an account of its own):
	// the code's relay enrolment moves it to the organisation's account,
	// whose member log another account may not read. The same account
	// (a rerun, a person's second machine) keeps its enrolment.
	// A machine the relay no longer accepts (revoked, as its organisation
	// does a machine it revokes) enrols again with the code too: on its
	// revoked certificate the organisation join cannot read the member log
	// and would keep the dead enrolment (journey revoked).
	if !again && m.Code != "" && machinecli.HoldsCertificate() && cfg.Server == m.Relay {
		want, werr := orgcli.JoinOrgID(m.Join)
		held, err := loginAccountOrg()
		switch {
		case relayRefuses(err):
			fmt.Fprintf(stderr, "The relay no longer accepts this machine's certificate (revoked); enrolling it again with the code.\n")
			again = true
		case !orgcli.OnThisMachine() && werr == nil && err == nil && held != want:
			fmt.Fprintf(stderr, "This machine's relay account does not hold organisation %s; enrolling it in the organisation's account with the code.\n", want)
			again = true
		}
	}
	enrolledNow := false
	if again || !machinecli.HoldsCertificate() {
		enrolledNow = true
		teststep.Here("join/relay-enrol")
		if m.Relay != "" {
			name, enrol := "", enrolCodeAt
			if m.Join == nil { // a relay's code: the name it says, or this machine names itself
				if !offer && machine == "" && !identity.ValidMachineName(m.Name) && loginInteractive() {
					// An invited person's machine: its host name, with no question.
					if machine = cleanHostName(); machine != "" {
						enrol = enrolHostAt
						fmt.Fprintf(stderr, "This machine's name at relay %s is %s, its host name (another: nfltr join --machine NAME).\n", m.Relay, machine)
					}
				}
				var err error
				if name, err = relayMachineName(machine, m.Name, m.Relay, "join", machineNameStdin, stderr); err != nil {
					return err
				}
			}
			cfg.Server, cfg.ProxyURL, cfg.RelayCertSHA256 = m.Relay, m.Proxy, m.Pin
			if rc := enrol(cfg, "join", m.Code, name); rc != 0 {
				return errors.New("the relay did not enrol this machine (above)")
			}
			if m.Join == nil {
				codeNameNote(name, m.Name, "join", stderr)
			}
			// The organisation's join below dials the relay just saved.
			_ = os.Setenv("NFLTR_SERVER", m.Relay)
			_ = os.Setenv("NFLTR_PROXY_URL", m.Proxy)
			_ = os.Setenv(relaytrust.PinEnv, m.Pin)
		} else if rc := machinecli.EnrolCode("join", m.Code, "", os.Getenv, stdout, stderr); rc != 0 {
			return errors.New("the relay did not enrol this machine (above)")
		}
	}
	if m.Join == nil { // a relay code: this machine is the relay's now
		if !enrolledNow {
			return orgcli.ErrAtRelay // a run again after an interrupt: the relay is saved now
		}
		at := orDefaultRelay(m.Relay)
		if m.Relay != "" {
			at = "relay " + m.Relay
		}
		fmt.Fprintf(stdout, "This machine is enrolled at %s.\n", at)
		if !offer { // an invite's: its join links it, or says it is of the organisation this machine is in
			return nil
		}
		if err := linkEnrolled(stdout, stderr); err != nil { // in an organisation already: the new enrolment is its person's
			return err
		}
		// Its first login: the organisation of one at a terminal, as
		// nfltr login's (offerOrg; one with none names nfltr org init).
		if offerOrg(loginInteractive(), stderr) != 0 {
			return errors.New("the organisation was not made (above); this machine stays enrolled at the relay: nfltr org init makes it")
		}
		return nil
	}
	teststep.Here("join/org")
	if err := joinLogin(m.Join, stdout, stderr); err != nil {
		_, code := errors.AsType[*orglog.CodeError](err) // refused by the code's signed entry before anything was signed: it names its own next command
		if !code && errors.Is(err, orgenrol.ErrIssuerRefused) && fresh {
			return refusedJoin(err, orgcli.JoinName(m.Join))
		}
		if enrolledNow { // kept: until the join is done it is the person's of the organisation this machine is in, if any
			if lerr := linkEnrolled(stdout, stderr); lerr != nil {
				return fmt.Errorf("%w; %w", err, lerr)
			}
		}
		if code {
			return err
		}
		return fmt.Errorf("%w (the relay enrolment is kept: run nfltr join again with the same code while it lasts, 15 minutes; the organisation's machine must be on: nfltr daemon install there)", err)
	}
	return nil
}

// refusedJoin is nfltr join's error when the organisation's issuer
// refused the join (err) of a machine with no relay enrolment before it:
// the enrolment it made is undone, as a retry with the same code would be
// refused again; name is the code's.
func refusedJoin(err error, name string) error {
	held, uerr := fleetcli.UndoEnrol(os.Getenv)
	name = cmp.Or(name, held, "<name>")
	if uerr != nil {
		return fmt.Errorf("%w; %w; then a new code: nfltr machines add %s on a machine in the organisation, then nfltr join here with its code", err, uerr, name)
	}
	return fmt.Errorf("%w; nothing of this join is kept (its relay enrolment is revoked): nfltr machines add %s on a machine in the organisation makes a code the issuer takes, then nfltr join here with its code", err, name)
}

// relayRefuses: the relay says this machine's certificate is good no more
// (revoked): it enrols again.
func relayRefuses(err error) bool {
	var se fleetapi.StatusError
	return errors.As(err, &se) && se.Status == http.StatusUnauthorized
}

// joinSignIn is nfltr join with a relay's sign-in link:
// this machine signs in at the relay's IdP as the relay's admin, and the
// relay enrols it; the relay is saved once it did.
func joinSignIn(cfg cliconfig.NfltrConfig, m orgcli.MachineCode, machine string, stdout, stderr io.Writer) error {
	if machinecli.HoldsCertificate() {
		return fmt.Errorf("this machine is enrolled at a relay already (%s): the sign-in enrols a relay's admin machine once; nothing was changed", orDefaultRelay(cfg.Server))
	}
	name, err := relayMachineName(machine, m.Name, m.Relay, "join", machineNameStdin, stderr)
	if err != nil {
		return err
	}
	cfg.Server, cfg.ProxyURL, cfg.RelayCertSHA256 = m.Relay, m.Proxy, m.Pin
	open := func(url string) error {
		fmt.Fprintf(stderr, "Sign in as relay %s's admin, in the browser: %s\n", m.Relay, url)
		_ = cliutil.OpenBrowser(url)
		return nil
	}
	if rc := enrolAt(cfg, func(getenv func(string) string) int {
		return machinecli.EnrolSignIn("join", m.SignIn, m.Client, name, open, getenv, stdout, stderr)
	}); rc != 0 {
		return errors.New("the relay did not enrol this machine (above)")
	}
	codeNameNote(name, m.Name, "join", stderr)
	fmt.Fprintf(stdout, "This machine is relay %s's admin. Next: nfltr org init (a new organisation).\n", m.Relay)
	return nil
}

func orDefaultRelay(server string) string {
	if server == "" {
		return "the default relay"
	}
	return server
}
