// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/relay/org/orgenrol"
)

// enrolCodeFile is the enrolment by code of nfltr login and config
// set-relay: file holds a bare relay enrolment code, or an enrolment bundle
// (nfltr machines add on a machine of the organisation), whose
// organisation join follows the relay enrolment.
// enrol redeems the code with
// the relay; the token and the fingerprints never go there.
func enrolCodeFile(file string, stdin io.Reader, stdout, stderr io.Writer, enrol func(code, name string, join []byte) int) int {
	data, err := readCodeFile(file, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "Error: --code-file: %v\n", err)
		return 1
	}
	name := "" // the machine's, when a relay code says it
	code, join, err := orgcli.SplitLoginBundle(data)
	if orgcli.IsMachineCode(data) { // a relay code (nfltr-relay machines code) or nfltr machines add's: its code, at the relay the flags name
		var m orgcli.MachineCode
		if m, err = orgcli.ParseMachineCode(data); err == nil && m.Code == "" {
			err = errors.New("the code carries no relay enrolment code")
		}
		code, name, join = m.Code, m.Name, m.Join
	}
	if err != nil {
		fmt.Fprintf(stderr, "Error: --code-file: %v\n", err)
		return 1
	}
	if join != nil {
		if err := signedout.Refuse(cfgDir()); err != nil {
			fmt.Fprintf(stderr, "Error: --code-file: %v\n", err)
			return 1
		}
	}
	fresh := !machinecli.HoldsCertificate() // refusedJoin undoes only this run's enrolment
	if rc := enrol(code, name, join); rc != 0 {
		if join == nil || !machinecli.HoldsCertificate() {
			return rc
		}
		// A rerun after the join failed: the code is spent; the issuer checks
		// that this machine's account name is the token's.
		fmt.Fprintln(stderr, "The relay refused the code (above); this machine holds a relay certificate already: joining the organisation with it.")
	}
	if join == nil {
		return 0
	}
	if err := joinLogin(join, stdout, stderr); err != nil {
		if errors.Is(err, orgenrol.ErrIssuerRefused) && fresh {
			fmt.Fprintf(stderr, "Error: joining the organisation: %v\n", refusedJoin(err, orgcli.JoinName(join)))
			return 1
		}
		fmt.Fprintf(stderr, "Error: joining the organisation: %v\nThe relay enrolment is kept. Run the same command again while the token lasts; the issuer must be running (nfltr org status on its machine).\n", err)
		return 1
	}
	return 0
}

// readPasted is a -'s text: what the person pastes at a prompt when stdin
// is a terminal (one line, Enter), else stdin to its end.
func readPasted(stdin io.Reader) ([]byte, error) {
	if data, asked, err := orgcli.PastedCode(stdin); asked {
		return data, err
	}
	return io.ReadAll(io.LimitReader(stdin, 16<<10))
}

// readCodeFile is --code-file's text, from file (-: stdin).
func readCodeFile(file string, stdin io.Reader) (data []byte, err error) {
	if file == "-" {
		data, err = readPasted(stdin)
	} else {
		data, err = os.ReadFile(file) // #nosec G304 -- the operator names the code file
	}
	if err == nil && len(data) == 0 {
		err = errors.New("the file is empty")
	}
	return data, err
}

// readJoinFile is nfltr login --join's code or invite, from file (-:
// stdin), never the command line.
func readJoinFile(file string, stdin io.Reader) ([]byte, error) {
	var data []byte
	var err error
	if file == "-" {
		data, err = readPasted(stdin)
	} else {
		data, err = os.ReadFile(file) // #nosec G304 -- the person names the code's file
	}
	if err == nil && len(bytes.TrimSpace(data)) == 0 {
		err = errors.New("the file is empty")
	}
	return data, err
}

// loginJoinCode is nfltr login --join INVITE --code-file CODE: the
// invite names its relay without a code (its inviter's machine mints
// none), CODE is that relay's code for this machine (its operator's,
// nfltr-relay machines code). It enrols this machine there, as machine ("":
// the name the code says), then joins.
// A pairing that cannot work is refused before any change; run again
// after an interrupt, a machine the code enrolled at that relay joins
// only.
func loginJoinCode(join []byte, joinFile, codeFile, machine string) int {
	refuse := func(rc int, format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "Error: "+format+"; nothing was changed\n", a...)
		return rc
	}
	r, ok := orgcli.InviteRelay(join)
	switch {
	case ok && r.Code != "":
		return refuse(2, "the invite carries its relay code: run nfltr login --join %s alone", inviteFileName(joinFile))
	case !ok:
		return refuse(2, "the invite is for nfltr.xyz (it names no relay of your own), where this machine signs in in the browser: run nfltr login --join %s alone", inviteFileName(joinFile))
	}
	text, err := readJoinFile(codeFile, os.Stdin)
	if err != nil {
		return refuse(1, "--code-file: %v", err)
	}
	m, err := orgcli.ParseMachineCode(text)
	if err != nil || m.Code == "" || m.Join != nil {
		return refuse(1, "--code-file: not a relay code (the relay's operator makes one: nfltr-relay machines code --name NAME)")
	}
	if m.Relay != r.Relay {
		return refuse(1, "the code is for relay %s, the invite for %s: ask %s's operator for a code for this machine", m.Relay, r.Relay, r.Relay)
	}
	held := machinecli.HoldsCertificate()
	refused := false
	if held && cliconfig.LoadConfig().Server == r.Relay {
		_, err := loginAccountOrg()
		refused = relayRefuses(err)
	}
	if !held || refused || cliconfig.LoadConfig().Server != r.Relay {
		// Held: a run again after the relay enrolled this machine and
		// before it was saved; the code's join saves it.
		if err := EnrolRelayCode(text, machine, os.Stderr); err != nil && (!held || !errors.Is(err, orgcli.ErrAtRelay)) {
			fmt.Fprintf(os.Stderr, "Error: the relay code: %v\n", err)
			return 1
		}
	}
	return orgcli.JoinText(join, machine, JoinMachineCode, EnrolRelayCode)
}

// inviteFileName is the invite's file as the person named it (- : INVITE,
// the file they saved it in).
func inviteFileName(file string) string {
	if file == "-" {
		return "INVITE"
	}
	return file
}
