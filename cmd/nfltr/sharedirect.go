// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !nfltr_teststep

package main

import (
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/p2p"
)

// shareBrowserDirect is a share's direct path to a receiving browser page
// (anoncli.UseBrowserDirect): the relay client's WebRTC answerer, the one
// place nfltr names it.
func shareBrowserDirect(stun string) agent.BrowserDirect { return &p2p.BrowserDirect{STUN: stun} }
