// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package proxyurl

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

// TestMain keeps this package's tests off any relay (agentcliguard).
// allow:wrapper
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
