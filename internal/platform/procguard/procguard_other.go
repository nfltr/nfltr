// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package procguard

import (
	"os/exec"
	"time"
)

// Alive and Terminate are no-ops on platforms with no OS process concept
// usable here (e.g. wasip1). A worker running on such a target never has a
// real subprocess PID to track, so orphan detection always reports "not
// found" rather than falsely claiming liveness.
func Alive(int) bool { return false }

func Terminate(int, int) error { return nil }

// StartTime always reports ok=false on these platforms; there is no
// process-identity primitive to query, so callers must never treat a
// missing start time as a confirmed match.
func StartTime(int) (time.Time, bool) { return time.Time{}, false }

// ConfigureNewProcessGroup is a no-op here; these platforms have no
// process-group concept for exec.Cmd to configure.
func ConfigureNewProcessGroup(*exec.Cmd) {}
