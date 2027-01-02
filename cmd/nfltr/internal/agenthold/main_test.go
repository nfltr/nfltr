// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agenthold

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

// TestMain keeps these tests off every real relay and agent CLI.
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
