// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package config implements `nfltr login` and `nfltr logout`: signing this
// machine in (browser, code, OIDC token), choosing the relay (login
// --relay) and leaving the account.
package config

import (
	"fmt"
	"os"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetcli"
)

// LoginCmd is `nfltr login`.
func LoginCmd(args []string) int { return configLogin(args) }

// LogoutCmd is `nfltr logout`.
func LogoutCmd(args []string) int {
	if cliutil.WantsHelp(args) {
		fmt.Fprintf(os.Stderr, "Usage: nfltr logout [--yes]\n\n%s.\n", LogoutDesc)
		return 0
	}
	yes := len(args) == 1 && args[0] == "--yes"
	if len(args) > 0 && !yes {
		fmt.Fprintln(os.Stderr, "nfltr logout takes --yes alone: Run 'nfltr logout --help' for usage.")
		return 2
	}
	return fleetcli.LogoutCmd(yes)
}

// LogoutDesc is logout's one line.
const LogoutDesc = "Leave the account: an admin machine revokes itself (not the account's last admin machine), then this machine's nfltr service is stopped and its certificate, key and organisation membership are removed, each path named; any other machine stays enrolled until an admin revokes it. On the computer that runs your organisation it asks first (--yes: answered), stops the organisation and keeps it and its keys here; nfltr login goes on with it"

// LoginHelpDoc returns the registry help doc for `nfltr login`.
func LoginHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr login [--no-browser] [--machine name] [--no-org] | --code-file F | --oidc-token F | --relay host:port|hosted ...",
		Examples: []string{
			"nfltr login                                      # sign this machine in with your browser; the first makes your organisation of one",
			"nfltr login --no-org                             # sign in only (CI, automation)",
			"nfltr login --code-file - < code                 # enrol with the dashboard's Add machine code",
			"nfltr login --relay relay.lan:8444 --proxy-url https://relay.lan:8444 --cert-sha256 <fp> --code-file - < admin-enrol-code",
			"nfltr login --relay hosted                       # back to nfltr.xyz",
		},
	}
}

// LogoutHelpDoc returns the registry help doc for `nfltr logout`.
func LogoutHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{UsageLine: "nfltr logout [--yes]", Examples: []string{"nfltr logout", "nfltr logout --yes                               # the question about your organisation is answered: no terminal needed"}}
}
