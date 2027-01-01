// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localendpoint

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
