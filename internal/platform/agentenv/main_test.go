// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentenv

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

// TestMain guards against real agent CLI execs and, through the guard, keeps
// every test (live ones included) off the user's persisted isolation cache.
// allow:wrapper
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
