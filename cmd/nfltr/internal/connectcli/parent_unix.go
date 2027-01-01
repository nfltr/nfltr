// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connectcli

import (
	"context"

	"github.com/nfltr/nfltr/internal/platform/ppidwatch"
)

var watchParentPID = ppidwatch.Watch // tests replace it

// WatchParent calls gone once the process that started this one exits:
// the kernel's parent-death signal where there is one (Linux, Android), else
// a poll of the parent pid (macOS): not both, so an idle process wakes on
// no timer for it (guard TestWatchParentPollsOnlyWithoutTheSignal). A parent that is PID 1 is watched
// by the signal alone: it is a container's main process (Docker,
// Kubernetes) or the service manager, and alive. A parent that died before
// the first read is not seen: it reads as 1 or as a subreaper, the same as
// a live one.
func WatchParent(ctx context.Context, gone func()) {
	if armParentDeathSignal(gone) {
		return
	}
	_ = watchParentPID(ctx, 0, gone)
}
