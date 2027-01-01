// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// CLI flag constants used across subcommands.
const (
	flagHelp     = cliutil.FlagHelp
	flagHelpAlt  = cliutil.FlagHelpAlt
	flagHelpChar = cliutil.FlagHelpChar
	flagJSON     = cliutil.FlagJSON
	flagDryRun   = cliutil.FlagDryRun
	subCmdChat   = cliutil.SubCmdChat
	healthPath   = cliutil.HealthPath
	healthzPath  = cliutil.HealthzPath
	osWindows    = cliutil.OSWindows
	localhostIP  = cliutil.LocalhostIP
	httpScheme   = cliutil.HTTPScheme
	httpsScheme  = cliutil.HTTPSScheme
)
