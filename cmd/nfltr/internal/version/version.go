// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package version implements the "nfltr version" subcommand. It is
// extracted out of package main because versionCmd only interacts with the
// rest of cmd/nfltr through its dispatch call (VersionCmd), its help doc
// (VersionCommandHelpDoc), the shared buildVersion string, and the
// BuildGitSHA/BuildDate overrides tests
// set to fake deterministic build metadata, so the boundary is closed and
// cannot leak into unrelated command groups. Exact precedent:
// diagnosecli/wiring.go, statuscli/wiring.go.
package version

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// commandHelpDoc aliases the shared registry-help type in internal/cliutil
// so VersionCommandHelpDoc returns the same shape package main's registry
// expects. Exact precedent: statuscli/wiring.go, transportcli/wiring.go.
type commandHelpDoc = cliutil.CommandHelpDoc
type helpSection = cliutil.HelpSection

// buildVersion mirrors package main's link-time buildVersion (set via
// -ldflags "-X main.buildVersion=<tag>"), which version cannot read
// directly since it cannot import package main. SetBuildVersion lets main
// propagate its value once at startup, mirroring internal/diagnosecli's and
// internal/statuscli's wiring.go pattern.
var buildVersion = "dev"

// SetBuildVersion sets the version string version reports in "nfltr
// version" output. Called once by package main at startup with its own
// link-time buildVersion.
func SetBuildVersion(v string) {
	buildVersion = v
}

// binaryName is the binary `version` names first; `nfltr update` reads a
// sibling's version from that line.
const binaryName = "nfltr"

// PublicCommit is the commit of the public source this release was built
// from; main sets it, "" outside a release.
var PublicCommit = ""

// BuildGitSHA and BuildDate are exported (rather than following the
// SetBuildVersion accessor pattern) so tests can override and restore them
// across t.Cleanup to fake deterministic build metadata.
var (
	BuildGitSHA = ""
	BuildDate   = ""
)

// VersionBuildInfo is the structured build metadata reported by "nfltr
// version --json" for the local build's
// git SHA.
type VersionBuildInfo struct {
	Version      string `json:"version"`
	GitSHA       string `json:"git_sha"`
	BuildDate    string `json:"build_date"`
	VCSModified  string `json:"vcs_modified,omitempty"`
	PublicCommit string `json:"public_commit,omitempty"`
}

// effectiveBuildVersionWithSHA augments "dev" buildVersion with the
// binary's VCS revision short-SHA when runtime/debug.BuildInfo provides
// one. Surfaces mixed-image worker pools in operator-facing UIs
// (nfltr.version label, dashboard worker table) where every dev-built
// worker would otherwise advertise nfltr.version=dev indistinguishably.
//
// Release versions (any non-empty non-"dev" value) are returned verbatim
// without an SHA suffix — operators already see the canonical release
// tag in those cases.
func effectiveBuildVersionWithSHA(version string, info *debug.BuildInfo) string {
	v := strings.TrimSpace(version)
	if v == "" {
		v = "dev"
	}
	if v != "dev" {
		return v
	}
	if info == nil {
		return v
	}
	for _, s := range info.Settings {
		if s.Key != "vcs.revision" {
			continue
		}
		rev := strings.TrimSpace(s.Value)
		if rev == "" {
			break
		}
		short := rev
		if len(short) > 7 {
			short = short[:7]
		}
		return v + "-" + short
	}
	return v
}

// CurrentVersionBuildInfo returns the effective build metadata for this
// binary,
// to report the local build's git SHA.
func CurrentVersionBuildInfo() VersionBuildInfo {
	info, _ := debug.ReadBuildInfo()
	v := versionBuildInfoFromDebug(buildVersion, BuildGitSHA, BuildDate, info)
	v.PublicCommit = PublicCommit
	return v
}

func versionBuildInfoFromDebug(version, gitSHA, date string, info *debug.BuildInfo) VersionBuildInfo {
	if strings.TrimSpace(gitSHA) == "" {
		gitSHA = debugBuildSetting(info, "vcs.revision")
	}
	if strings.TrimSpace(date) == "" {
		date = debugBuildSetting(info, "vcs.time")
	}
	return VersionBuildInfo{
		Version:     effectiveBuildVersionWithSHA(version, info),
		GitSHA:      gitSHA,
		BuildDate:   date,
		VCSModified: debugBuildSetting(info, "vcs.modified"),
	}
}

func debugBuildSetting(info *debug.BuildInfo, key string) string {
	if info == nil {
		return ""
	}
	for _, setting := range info.Settings {
		if setting.Key == key {
			return strings.TrimSpace(setting.Value)
		}
	}
	return ""
}

func formatVersionText(info VersionBuildInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", binaryName, info.Version)
	if info.PublicCommit != "" {
		fmt.Fprintf(&b, "public commit: %s\n", info.PublicCommit)
	}
	if info.GitSHA != "" {
		fmt.Fprintf(&b, "git: %s\n", info.GitSHA)
	}
	if info.BuildDate != "" {
		fmt.Fprintf(&b, "built: %s\n", info.BuildDate)
	}
	if info.VCSModified != "" {
		fmt.Fprintf(&b, "vcs_modified: %s\n", info.VCSModified)
	}
	return b.String()
}

// VersionCmd is the entry point for "nfltr version".
func VersionCmd(args []string) int {
	fs := flag.NewFlagSet("nfltr version", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "emit structured build metadata as JSON")

	if err := cliutil.ParseFlags(fs, args); err != nil {
		return 1
	}

	info := CurrentVersionBuildInfo()

	if *asJSON {
		b, err := json.Marshal(info)
		if err != nil {
			fmt.Fprintf(os.Stderr, "encode version info: %v\n", err)
			return 1
		}
		fmt.Println(string(b))
		return 0
	}

	fmt.Print(formatVersionText(info))
	return 0
}

// VersionCommandHelpDoc is the registry help doc for "nfltr version".
func VersionCommandHelpDoc() commandHelpDoc {
	return commandHelpDoc{
		UsageLine: "nfltr version [--json]",
		Sections: []helpSection{{Title: "Description", Lines: []string{
			"Print CLI version and build metadata for release verification.",
			"Use --json for machine-readable output (version, git_sha, build_date, public_commit).",
			"A release names the commit of the public source it was built from.",
		}}},
		Examples: []string{
			"nfltr version",
			"nfltr version --json",
		},
	}
}
