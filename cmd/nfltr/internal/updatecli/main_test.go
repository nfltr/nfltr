// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package updatecli

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

// TestMain keeps these tests off every real relay and agent CLI the host or
// a node agent's environment points at.
//
// The installed version is a release's: one that is none ("dev", a build's
// default) is updated only with --allow-older.
func TestMain(m *testing.M) {
	buildVersion = "v1.0.0"
	os.Exit(agentcliguard.Run(m))
}
