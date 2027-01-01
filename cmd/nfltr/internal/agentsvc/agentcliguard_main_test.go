// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentsvc

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

// TestMain keeps these tests off every real relay and agent CLI the host or
// a node agent's environment points at.
// allow:wrapper — the guard every relay-reaching test package installs.
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
