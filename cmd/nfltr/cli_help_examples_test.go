// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

// TestEverySubcommandHelpHasExamples verifies that every top-level CLI
// subcommand's --help text contains at least one example.
//
// Capture strategy: call generateCommandUsage(buf, name) for each registry
// command — this is the canonical help path for all registry-driven commands.
// For commands whose help is generated outside the registry (custom fs.Usage),
// the fix is to add a HelpDoc with at least one Examples entry so the
// registry-driven path also produces examples.
//
// Pass criteria: output contains "example" (case-insensitive) OR a line that
// starts with "$ nfltr" (for prose-only docs that inline command invocations).
//
// Allowlist: MCP backend sub-processes (mcp, cursor-mcp, claude-mcp,
// copilot-mcp) and the meta commands (help, tcp-connect).

import (
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp/cliapptest"
)

// helpExamplesAllowlist contains commands that are explicitly exempt from the
// "must have examples" requirement: meta commands whose examples live under a
// sibling command.
var helpExamplesAllowlist = map[string]bool{
	"help":        true, // meta; prints top-level usage
	"tcp-connect": true, // documented under "tcp"
}

func TestEverySubcommandHelpHasExamples(t *testing.T) {
	cliapptest.EveryCommandHasExamples(t, app, helpExamplesAllowlist)
}
