// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"io"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// CLI flag constants used across subcommands. Mirrors package main's
// main_constants.go so transportcli can be built without importing package
// main (which is not importable).
const (
	flagHelp     = cliutil.FlagHelp
	flagHelpAlt  = cliutil.FlagHelpAlt
	flagHelpChar = cliutil.FlagHelpChar
	osWindows    = "windows"
)

// commandHelpDoc, subCmd, and helpSection alias the shared registry-help
// types in internal/cliutil so transportcli's *CommandHelpDoc functions
// return the same shape package main's registry expects.
type (
	commandHelpDoc = cliutil.CommandHelpDoc
	subCmd         = cliutil.SubCmd
	helpSection    = cliutil.HelpSection
)

// buildVersion mirrors package main's link-time buildVersion (set via
// -ldflags "-X main.buildVersion=<tag>"), which transportcli cannot read
// directly since it cannot import package main. SetBuildVersion lets main
// propagate its value once at startup.
var buildVersion = "dev"

// SetBuildVersion sets the version string transportcli commands report in
// their startup logs. Called once by package main at startup with its own
// link-time buildVersion.
func SetBuildVersion(v string) {
	buildVersion = v
}

// generateCommandUsage writes command-specific help text from package
// main's registry. transportcli cannot import package main directly, so
// main supplies its registry-driven help printer via
// SetGenerateCommandUsage; falls back to writing nothing until main wires
// it up.
var generateCommandUsage = func(w io.Writer, name string) bool {
	return false
}

// SetGenerateCommandUsage lets package main supply its registry-driven
// per-command help printer, since transportcli cannot import package main
// to call it directly. Called once by main at startup.
func SetGenerateCommandUsage(fn func(w io.Writer, name string) bool) {
	generateCommandUsage = fn
}

// retryTransient5xxSleep is the sleep function used when retrying transient
// 5xx errors while fetching connected peers. It is a package-level variable
// so tests can override it to skip real waits.
var retryTransient5xxSleep = time.Sleep
