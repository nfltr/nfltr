// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/agentsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/catcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	configcmd "github.com/nfltr/nfltr/cmd/nfltr/internal/config"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/diagnosecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/execsvc"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/fleetcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/laptop"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/servicescli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/signedout"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/statuscli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/updatecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/version"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
	"github.com/nfltr/nfltr/internal/platform/secureenclave"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// buildVersion is set at link-time via -ldflags "-X main.buildVersion=<tag>".
// Falls back to "dev" for local builds.
var buildVersion = "dev"

// publicCommit is the commit of the public source a release is built from,
// set at link-time via -ldflags "-X main.publicCommit=<commit>"; "" else.
var publicCommit string

func main() {
	// A test env asking for the fake Enclave never gets this Mac's real one.
	if err := secureenclave.RefuseRealInTest(); err != nil {
		fmt.Fprintln(os.Stderr, "nfltr:", err)
		os.Exit(2)
	}
	laptop.CapGOMAXPROCS()
	restoreHandedOverEnv()
	agentwire.SetClient("nfltr", buildVersion)
	transportcli.SetBuildVersion(buildVersion)
	tunnelcli.SetBuildVersion(buildVersion)
	transportcli.SetGenerateCommandUsage(generateCommandUsage)
	statuscli.SetBuildVersion(buildVersion)
	diagnosecli.SetBuildVersion(buildVersion)
	version.SetBuildVersion(buildVersion)
	version.PublicCommit = publicCommit
	updatecli.SetGenerateCommandUsage(generateCommandUsage)
	updatecli.SetBuildVersion(buildVersion)
	cliconfig.ApplySavedRelay()
	anoncli.UseBrowserDirect(shareBrowserDirect)
	catcli.Codes = catcli.OpenCode
	catcli.LinkBrowserDirect = shareBrowserDirect
	// A harness's NFLTR_OWNER_PID: nothing it starts (nfltr up, dial, http)
	// outlives it, even when it dies before its cleanups.
	if err := ppidwatch.TerminateWhenOwnerExits(30 * time.Second); err != nil {
		fmt.Fprintln(os.Stderr, "nfltr:", err)
		os.Exit(2)
	}
	os.Exit(app.Main(os.Args[1:]))
}

// upFileLoads checks the up file nfltr daemon install runs as nfltr up
// loads it.
func upFileLoads(path string) error {
	_, err := upcli.Load(path, upcli.Common{})
	return err
}

// inOrg refuses f, a command on an organisation, while this computer's is
// signed out (package signedout): none is made, joined or taken over beside it.
func inOrg(f func([]string) int) func([]string) int {
	return func(args []string) int {
		if !cliutil.WantsHelp(args) && (len(args) == 0 || args[0] != "help") {
			if err := signedout.Refuse(filepath.Dir(cliconfig.ConfigPath())); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				return 1
			}
		}
		return f(args)
	}
}

// commandHandlers dispatches `nfltr <command>`. Every key has a registry
// entry (cmd_registry_entries.go); TestCommandDispatchMatchesRegistry keeps
// the two, the top-level help and completion equal. The orchestration and
// relay commands run through plugin dispatch (cmd_registry.go runPlugin).
var commandHandlers = map[string]func([]string) int{
	"http":       tunnelcli.HttpCmd,
	"pipe":       catcli.Run["pipe"],
	"forward":    catcli.Run["forward"],
	"ssh":        catcli.Run["ssh"],
	"cp":         catcli.Run["cp"],
	"perf":       catcli.Run["perf"],
	"serve":      catcli.Run["serve"],
	"inbox":      catcli.InboxCmd,
	"send":       anoncli.SendCmd,
	"receive":    anoncli.ReceiveCmd,
	"login":      configcmd.LoginCmd,
	"logout":     configcmd.LogoutCmd,
	"up":         upcli.Cmd,
	"daemon":     func(args []string) int { return agentsvc.Cmd(args, upFileLoads) },
	"services":   servicescli.Cmd,
	"status":     statuscli.StatusCmd,
	"machines":   inOrg(fleetcli.MachinesCmd),
	"org":        inOrg(orgcli.Cmd),
	"access":     inOrg(orgcli.AccessCmd),
	"people":     inOrg(orgcli.PeopleCmd(fleetcli.Forget)),
	"join":       inOrg(orgcli.JoinCmd(configcmd.JoinMachineCode, configcmd.EnrolRelayCode)),
	"update":     updatecli.UpdateCmd,
	"completion": func(args []string) int { return app.CompletionCmd(args) },
	"version":    version.VersionCmd,
	"help":       func(args []string) int { return app.HelpHandler(args) },
	// Reached with no program (or a flag first), or where execsvc's init
	// has no guard (not unix).
	execsvc.GuardCommand: func(args []string) int {
		if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
			app.CommandUsage(os.Stdout, execsvc.GuardCommand)
			return 0
		}
		fmt.Fprintln(os.Stderr, "usage: nfltr exec-guard PROGRAM [ARG...] | --sweep (unix)")
		return 2
	},
}
