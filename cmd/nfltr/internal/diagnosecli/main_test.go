// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package diagnosecli

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func init() { stalltest.LongHandshake() }

// TestMain keeps these tests off every real relay and agent CLI the host or
// a node agent's environment points at.
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
