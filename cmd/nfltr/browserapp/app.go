// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package browserapp is nfltr-browser's command line: nfltr's up and cat
// serve with a browser direct path (browser_direct, --browser-direct), whose
// WebRTC stack (pion, relay client p2p.BrowserDirect) nfltr does not link
// (TestBinaryLinkTable). Users run it as `nfltr browser up ...` or `nfltr
// browser serve ...`: nfltr's plugin dispatch execs nfltr-browser.
// cmd/nfltr-browser is its main; it lives under cmd/nfltr so it shares
// cmd/nfltr/internal.
package browserapp

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/transportcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/internal/platform/envhandoff"
	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/p2p"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

const usage = `nfltr-browser: nfltr up and nfltr serve with browser direct paths
(browser_direct: true, --browser-direct): an address's browser visitors may
open streams on WebRTC data channels to this machine.

Usage:
  nfltr browser up [flags]          nfltr up, browser_direct allowed
  nfltr browser serve [flags]   nfltr serve, --browser-direct allowed
  nfltr browser version
`

// Main runs nfltr-browser with args (without its own name).
func Main(args []string, version string) int {
	if err := envhandoff.Restore(); err != nil {
		fmt.Fprintln(os.Stderr, "nfltr-browser:", err)
		return 1
	}
	agentwire.SetClient("nfltr", version)
	transportcli.SetBuildVersion(version)
	tunnelcli.SetBuildVersion(version)
	upcli.NewBrowserDirect = func(stun string) agent.BrowserDirect { return &p2p.BrowserDirect{STUN: stun} }
	cliconfig.ApplySavedRelay()
	// A harness's NFLTR_OWNER_PID: nothing it starts outlives it.
	if err := ppidwatch.TerminateWhenOwnerExits(30 * time.Second); err != nil {
		fmt.Fprintln(os.Stderr, "nfltr-browser:", err)
		return 2
	}
	return run(args, version, os.Stdout, os.Stderr)
}

func run(args []string, version string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if f, ok := catcli.Run[args[0]]; ok {
		return f(args[1:])
	}
	switch args[0] {
	case "up":
		return upcli.Cmd(args[1:])
	case "version", "--version":
		fmt.Fprintln(stdout, "nfltr-browser", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "nfltr-browser: unknown command %q\n\n%s", args[0], usage)
	return 2
}
