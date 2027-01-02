// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp/cliapptest"
)

// TestEveryServerFlagDefaultsToTheHostedRelay: every --server and
// --proxy-url of nfltr's commands defaults to the shared hosted relay.
// `login --proxy-url` (with --relay) is the URL to save, not a relay to use.
func TestEveryServerFlagDefaultsToTheHostedRelay(t *testing.T) {
	cliapptest.ServerFlagsDefaultToHostedRelay(t, docTreeForTest(t), []string{"nfltr login"}, 11) // 11 since share went (2026-11-30)
}
