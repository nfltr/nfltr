// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package updatecli implements the "nfltr update" subcommand (self-update
// to the latest version). It is extracted out of package main because
// updateCmd only interacts with the rest of cmd/nfltr through a single
// dispatch call (UpdateCmd), its help doc (UpdateCommandHelpDoc), and the
// shared buildVersion string, so the boundary is closed and cannot leak
// into unrelated command groups.
package updatecli

import (
	"io"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// CLI flag constants used across subcommands. Mirrors package main's
// main_constants.go so updatecli can be built without importing package
// main (which is not importable).
const (
	flagHelp     = cliutil.FlagHelp
	flagHelpAlt  = cliutil.FlagHelpAlt
	flagHelpChar = cliutil.FlagHelpChar
	osWindows    = cliutil.OSWindows
)

// commandHelpDoc and helpSection alias the shared registry-help types in
// internal/cliutil so UpdateCommandHelpDoc returns the same shape package
// main's registry expects.
type (
	commandHelpDoc = cliutil.CommandHelpDoc
	helpSection    = cliutil.HelpSection
)

// generateCommandUsage writes command-specific help text from package
// main's registry. updatecli cannot import package main directly, so main
// supplies its registry-driven help printer via SetGenerateCommandUsage;
// falls back to writing nothing until main wires it up.
var generateCommandUsage = func(w io.Writer, name string) bool {
	return false
}

// SetGenerateCommandUsage lets package main supply its registry-driven
// per-command help printer, since updatecli cannot import package main to
// call it directly. Called once by main at startup.
func SetGenerateCommandUsage(fn func(w io.Writer, name string) bool) {
	generateCommandUsage = fn
}

// buildVersion mirrors package main's link-time buildVersion (set via
// -ldflags "-X main.buildVersion=<tag>"), which updatecli cannot read
// directly since it cannot import package main. SetBuildVersion lets main
// propagate its value once at startup, mirroring internal/statuscli's
// wiring.go pattern.
var buildVersion = "dev"

// SetBuildVersion sets the version string updatecli compares against the
// latest release. Called once by package main at startup with its own
// link-time buildVersion.
func SetBuildVersion(v string) {
	buildVersion = v
}
