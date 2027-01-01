// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package procguard

import (
	"os/exec"
	"strconv"
	"time"
)

// startTimeFromPS reports the wall-clock time pid was started, derived from
// `ps -o etime=` (portable elapsed time) rather than parsing a
// locale-dependent `ps -o lstart=` timestamp. Linux and Darwin both expose
// etime, while Darwin does not expose GNU ps's etimes keyword. Resolution is
// whole seconds, so callers comparing against a persisted start timestamp
// must apply a tolerance. Returns ok=false when pid<=0, the process is gone,
// or ps cannot be queried (never a false start time).
func startTimeFromPS(pid int) (time.Time, bool) {
	if pid <= 0 {
		return time.Time{}, false
	}
	out, err := exec.Command("ps", "-o", "etime=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return time.Time{}, false
	}
	elapsed, err := parseProcessElapsedTime(string(out))
	if err != nil {
		return time.Time{}, false
	}
	return time.Now().Add(-elapsed), true
}
