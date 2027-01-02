// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package laptop

import (
	"syscall"
	"time"
)

// cpuTime is the process's CPU time so far, user and system.
func cpuTime() (time.Duration, bool) {
	p, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, false
	}
	var made, ended, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(p, &made, &ended, &kernel, &user); err != nil {
		return 0, false
	}
	span := func(f syscall.Filetime) time.Duration { // in 100 ns, a length and not a date
		return time.Duration(int64(f.HighDateTime)<<32|int64(f.LowDateTime)) * 100
	}
	return span(kernel) + span(user), true
}
