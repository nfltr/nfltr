// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapptest

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

// TestMain keeps these tests off every real relay and agent CLI the host
// points at. allow:wrapper (the guard's entry point)
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
