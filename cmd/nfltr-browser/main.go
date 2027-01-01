// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Command nfltr-browser is nfltr up and nfltr serve with browser direct
// paths (WebRTC, pion), which nfltr does not link. nfltr runs it for `nfltr
// browser ...` (plugin dispatch). The command line is cmd/nfltr/browserapp.
package main

import (
	"os"

	"github.com/nfltr/nfltr/cmd/nfltr/browserapp"
)

// buildVersion is set at link-time via -ldflags "-X main.buildVersion=<tag>".
var buildVersion = "dev"

// allow:wrapper (the binary is browserapp)
func main() { os.Exit(browserapp.Main(os.Args[1:], buildVersion)) }
