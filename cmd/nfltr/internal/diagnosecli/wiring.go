// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package diagnosecli is nfltr status's connection ladder (DNS, TLS, gRPC,
// auth): status runs it when the relay check fails.
package diagnosecli

import (
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// commandHelpDoc aliases the shared registry-help type in internal/cliutil
// so DiagnoseCommandHelpDoc returns the same shape package main's registry
// expects. Exact precedent: statuscli/wiring.go, transportcli/wiring.go.
type commandHelpDoc = cliutil.CommandHelpDoc

// buildVersion mirrors package main's link-time buildVersion (set via
// -ldflags "-X main.buildVersion=<tag>"), which diagnosecli cannot read
// directly since it cannot import package main. SetBuildVersion lets main
// propagate its value once at startup, mirroring internal/statuscli's and
// internal/transportcli's wiring.go pattern.
var buildVersion = "dev"

// SetBuildVersion sets the version string diagnosecli reports in its
// startup banner. Called once by package main at startup with its own
// link-time buildVersion.
func SetBuildVersion(v string) {
	buildVersion = v
}
