// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_teststep

package main

import (
	"os"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catcli"
)

// A test-tagged nfltr links-lab is a machine whose inbox gives out a link
// (catcli.LinksLab), for the receive page's tests; the released nfltr has no
// such command.
func init() {
	if len(os.Args) > 1 && os.Args[1] == "links-lab" {
		catcli.LinkBrowserDirect = shareBrowserDirect
		os.Exit(catcli.LinksLab(os.Args[2:]))
	}
}
