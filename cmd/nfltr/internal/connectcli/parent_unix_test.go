// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package connectcli

import (
	"context"
	"runtime"
	"testing"
	"time"
)

// A parent that is PID 1 is a parent, not a dead one: an application run
// as a container's main process (Docker, Kubernetes) starts `nfltr pipe
// --exit-with-parent` or its owned sidecar with parent PID 1. Treating
// that as gone ended every such child at once (parent_gone, found by
// github.com/nfltr/examples dotnet-fleet's control plane, PID 1 in its container).
func TestWatchParentUnderPID1IsNotGone(t *testing.T) {
	//serial: replaces the package's watchParentPID for the test
	prev := watchParentPID
	t.Cleanup(func() { watchParentPID = prev })
	watchParentPID = func(context.Context, time.Duration, func()) bool { return false } // the parent is 1
	gone := false
	WatchParent(t.Context(), func() { gone = true })
	if gone {
		t.Fatal("WatchParent reported a PID 1 parent gone")
	}
}

// Where the kernel's parent-death signal is armed (Linux, Android) the
// parent pid is not polled as well: the 2 s poll woke every idle forward
// process for nothing. Elsewhere (macOS) the poll is the watch.
func TestWatchParentPollsOnlyWithoutTheSignal(t *testing.T) {
	//serial: replaces the package's watchParentPID for the test
	prev := watchParentPID
	t.Cleanup(func() { watchParentPID = prev })
	polled := false
	watchParentPID = func(context.Context, time.Duration, func()) bool { polled = true; return true }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	WatchParent(ctx, func() {})
	if want := runtime.GOOS != "linux" && runtime.GOOS != "android"; polled != want {
		t.Fatalf("on %s the parent pid polled: %v, want %v", runtime.GOOS, polled, want)
	}
}
