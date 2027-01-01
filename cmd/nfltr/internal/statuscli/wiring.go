// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package statuscli implements the "nfltr status" subcommand. It is
// extracted out of package main because statusCmd only interacts with the
// rest of cmd/nfltr through a single dispatch call (StatusCmd), its help
// doc (StatusCommandHelpDoc), and the shared buildVersion string, so the
// boundary is closed and cannot leak into unrelated command groups.
package statuscli

import (
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// commandHelpDoc aliases the shared registry-help type in internal/cliutil
// so StatusCommandHelpDoc returns the same shape package main's registry
// expects. Exact precedent: transportcli/wiring.go.
type commandHelpDoc = cliutil.CommandHelpDoc

// buildVersion mirrors package main's link-time buildVersion (set via
// -ldflags "-X main.buildVersion=<tag>"), which statuscli cannot read
// directly since it cannot import package main. SetBuildVersion lets main
// propagate its value once at startup, mirroring internal/transportcli's
// wiring.go pattern.
var buildVersion = "dev"

// SetBuildVersion sets the version string statuscli reports in its startup
// banner. Called once by package main at startup with its own link-time
// buildVersion.
func SetBuildVersion(v string) {
	buildVersion = v
}
