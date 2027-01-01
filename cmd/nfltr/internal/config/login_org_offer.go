// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/term"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/relay/client/machinecert"
)

// loginInteractive reports whether the login can ask (standard input and
// error are terminals); tests replace it.
var loginInteractive = func() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())) // #nosec G115 -- file descriptors
}

// loginOrgInit is nfltr org init as the login runs it (orgcli.LoginInit);
// tests replace it.
var loginOrgInit = orgcli.LoginInit

// loginSignInRule is the root's default sign-in rule, the relay's named IdP
// (orgcli.LoginSignInRule); tests replace it.
var loginSignInRule = orgcli.LoginSignInRule

// loginAccountOrg is the organisation this machine's relay account holds,
// "" for none (orgcli.AccountOrg); tests replace it.
var loginAccountOrg = orgcli.AccountOrg

// offerOrg is the first login's organisation of one: after a machine's
// first relay enrolment that joined no organisation, on a machine in none,
// a login that may make one (makeOrg: interactive, no --no-org, no
// --oidc-token) makes it here when the relay says the account holds none:
// nfltr org init, which makes the root (Touch ID on a Mac with a Secure
// Enclave, else a passphrase asked here), writes the recovery
// key and joins this machine. An account that holds one is told to join
// it; a login that may not make one, or a relay that cannot say, prints
// one line on how to make it later. On the root's machine of an
// organisation with no sign-in rule (an init the relay's IdP could not be
// pinned at), the login signs the relay's named IdP as its default
// (spec/orgidp). The exit status is init's, else 0.
func offerOrg(makeOrg bool, stderr io.Writer) int {
	cfgDir := filepath.Dir(cliconfig.ConfigPath())
	if orgcli.OnThisMachine() {
		loginSignInRule(stderr, false)
		return 0
	}
	saved, err := machinecert.Load(cfgDir)
	if err != nil {
		return 0 // no relay enrolment: nothing to offer on
	}
	const later = "This machine is in no organisation. Make one later with nfltr org init (its root stays on that machine), or join your account's with a code from nfltr machines add on its issuer's machine (nfltr join here)."
	if !makeOrg {
		fmt.Fprintln(stderr, later)
		return 0
	}
	org, err := loginAccountOrg()
	if err != nil {
		fmt.Fprintf(stderr, "Made no organisation: %v.\n%s\n", err, later)
		return 0
	}
	if org != "" {
		fmt.Fprintf(stderr, "Your account has organisation %s, so this login made none: join this machine to it with a code from nfltr machines add %s on its issuer's machine, then nfltr join here.\n", org, saved.Name)
		return 0
	}
	fmt.Fprintln(stderr, orgcli.LoginRootPrompt())
	return loginOrgInit() // init signs the relay's named IdP as the default sign-in rule
}
