// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sharesecret

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/relaycore/internal/platform/leakcheck"
)

func TestMain(m *testing.M) { os.Exit(leakcheck.Run(m)) }
