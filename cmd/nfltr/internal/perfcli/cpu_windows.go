// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package perfcli

import (
	"syscall"
	"time"
)

// CPUTime is this process's user + system CPU so far; -1 when unknown.
func CPUTime() time.Duration {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return -1
	}
	var c, e, k, u syscall.Filetime
	if syscall.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return -1
	}
	ft := func(f syscall.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration((ft(k) + ft(u)) * 100) // 100 ns units
}
