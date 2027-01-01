// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package ppidwatch

import (
	"errors"
	"syscall"
)

// processAlive probes pid with signal 0; EPERM means it exists.
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
