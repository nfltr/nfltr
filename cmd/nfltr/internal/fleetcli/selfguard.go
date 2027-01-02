// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

// Foot-gun guards: nfltr machines
// revoke and nfltr logout refuse, before any change, what would lose this
// machine's own place in its organisation or the organisation's issuer.

import (
	"fmt"
	"io"
	"path/filepath"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// revokesSelf: arg (a machine name or id, id the relay's machine for it
// or "") is this machine: its relay machine id or its organisation name.
func revokesSelf(arg, id string) bool {
	dir := filepath.Dir(cliconfig.ConfigPath())
	if s, err := machinecert.Load(dir); err == nil && (arg == s.MachineID || id == s.MachineID) {
		return true
	}
	if m, err := orgmachine.Open(filepath.Join(dir, "org", "machine")); err == nil {
		if c, _ := m.Current(); c != nil && c.Subject.CommonName == arg {
			return true
		}
	}
	return false
}

func refuseSelfRevoke(stderr io.Writer, arg string) int {
	if signedout.ServesIssuer(filepath.Dir(cliconfig.ConfigPath())) {
		fmt.Fprintf(stderr, "nfltr machines revoke: %s is this machine, and it serves your organisation's issuer: revoked, no machine could be added, renewed or revoked again; to sign this computer out for a while, run nfltr logout here; to have another run it, move the issuer (nfltr org move receive on the machine that takes over); nothing was revoked\n", arg)
		return 1
	}
	fmt.Fprintf(stderr, "nfltr machines revoke: %s is this machine: revoking it here ends this machine's own relay credential, organisation certificate and grants; to take this machine out, run nfltr logout here, or nfltr machines revoke %s on another machine of the account; to leave your organisation with every machine of yours, run nfltr people leave here; nothing was revoked\n", arg, arg)
	return 1
}
