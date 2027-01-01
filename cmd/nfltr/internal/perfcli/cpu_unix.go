// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package perfcli

import (
	"syscall"
	"time"
)

// CPUTime is this process's user + system CPU so far; -1 when unknown.
func CPUTime() time.Duration {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return -1
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
