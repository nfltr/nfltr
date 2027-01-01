// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"context"
	"os"

	"golang.org/x/sys/windows"
)

// WatchParent opens the parent's process handle now and calls gone once it
// is signalled (the parent exited). Launchers should also put this process
// in a Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
func WatchParent(ctx context.Context, gone func()) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(os.Getppid()))
	if err != nil {
		gone() // no parent to wait on: it is gone already
		return
	}
	go func() {
		defer windows.CloseHandle(h) //nolint:errcheck
		for ctx.Err() == nil {
			if ev, _ := windows.WaitForSingleObject(h, 500); ev == windows.WAIT_OBJECT_0 {
				gone()
				return
			}
		}
	}()
}
