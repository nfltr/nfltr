// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !linux

package procguard

import "time"

// StartTime reports the wall-clock time pid was started; see startTimeFromPS.
func StartTime(pid int) (time.Time, bool) { return startTimeFromPS(pid) }
