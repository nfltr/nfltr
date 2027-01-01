// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp/cliapptest"
)

// TestCommandDispatchMatchesRegistry fails the build when the top-level
// help, completion and dispatch drift apart: every dispatched command has a
// registry entry, every visible registry command is in the help and the
// completion, and hidden commands are in neither.
func TestCommandDispatchMatchesRegistry(t *testing.T) {
	t.Parallel()
	cliapptest.DispatchMatchesRegistry(t, app)
}
