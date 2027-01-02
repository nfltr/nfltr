// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func init() { stalltest.LongHandshake() }

// TestMain keeps the host's real agent CLIs out of this package's tests.
// allow:wrapper
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
