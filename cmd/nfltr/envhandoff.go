// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"

	"github.com/nfltr/nfltr/internal/platform/envhandoff"
)

// restoreHandedOverEnv takes the environment a node handed over on an
// inherited descriptor (an agent process behind --agent-pid-namespace's
// stock unshare wrapper); it fails closed when the handoff is unreadable.
func restoreHandedOverEnv() {
	if err := envhandoff.Restore(); err != nil {
		fmt.Fprintln(os.Stderr, "nfltr:", err)
		os.Exit(1)
	}
}
