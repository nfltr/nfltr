// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

// buildVersion mirrors package main's link-time buildVersion (set via
// -ldflags "-X main.buildVersion=<tag>"), which tunnelcli cannot read
// directly since it cannot import package main. SetBuildVersion lets main
// propagate its value once at startup.
var buildVersion = "dev"

// SetBuildVersion sets the version string the tunnel runtime reports in its
// startup logs. Called once by package main at startup with its own
// link-time buildVersion.
func SetBuildVersion(v string) {
	buildVersion = v
}
