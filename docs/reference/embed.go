// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package reference exports the generated references other modules check
// their docs against, so a consumer that vendors nfltr reads them offline.
package reference

import _ "embed"

// CLICommands is cli-commands.json: nfltr's commands, their flags and
// defaults, the plugin commands and the retired names
// (TestCLICommandsDocIsCurrent in cmd/nfltr writes it).
//
//go:embed cli-commands.json
var CLICommands []byte

// CLIReference is nfltr-cli.md, the CLI reference: one section per public
// command with its --help (TestDocsReferenceIsCurrent in cmd/nfltr writes
// its generated part). The site's diagram truth check reads its command
// sections.
//
//go:embed nfltr-cli.md
var CLIReference string
