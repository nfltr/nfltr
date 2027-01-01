// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

// CLI flag constants used across subcommands.
const (
	FlagHelp     = "--help"
	FlagHelpAlt  = "-help"
	FlagHelpChar = "-h"
	FlagJSON     = "--json"
	FlagDryRun   = "--dry-run"
	FlagTask     = "--task"
	SubCmdChat   = "chat"
	HealthPath   = "/health"
	HealthzPath  = "/healthz"
	OSWindows    = "windows"
	LocalhostIP  = "127.0.0.1"
	HTTPScheme   = "http"
	HTTPSScheme  = HTTPScheme + "s"
)

// A2AChunkTransport is the artifact transport value naming the a2a-chunk
// transport, used by both package main and internal/mcpadapters.
const A2AChunkTransport = "a2a-chunk"

// WantsHelp reports whether args ask for help: -h, -help or --help before
// any "--" terminator.
func WantsHelp(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case FlagHelp, FlagHelpAlt, FlagHelpChar:
			return true
		}
	}
	return false
}

// ConnectAttempts is how many connection attempts a --retries value makes:
// at least one, so --retries 0 is one attempt and no retry (it made none).
// Guard: TestConnectAttempts.
func ConnectAttempts(retries int) int { return max(retries, 1) }
