// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package plugin

import (
	"fmt"
	"os"
	"syscall"
)

// run replaces this process with path: same pid, same environment, so the
// plugin's exit code and every signal are the caller's without forwarding.
func run(path string, argv []string) (int, error) {
	err := syscall.Exec(path, argv, os.Environ())
	return 0, fmt.Errorf("exec %s: %w", path, err)
}
