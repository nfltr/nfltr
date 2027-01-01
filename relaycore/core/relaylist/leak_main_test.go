// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaylist

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/internal/platform/leakcheck"
)

func init() { stalltest.LongHandshake() }

// TestMain fails the package when its tests leave goroutines running.
func TestMain(m *testing.M) { os.Exit(leakcheck.Run(m)) }
