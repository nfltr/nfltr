// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package ppidwatch

import (
	"context"
	"os"
	"time"
)

var (
	osGetppid = os.Getppid
	osExit    = os.Exit
)

const defaultCheckInterval = 2 * time.Second

// Watch reads this process's parent now and then, until ctx ends, polls it
// every interval (<=0: 2s); gone runs once the parent changed: the process
// was reparented, to init (launchd on macOS) or to a subreaper such as
// systemd --user, so its parent died. It returns once armed: a parent that
// dies right after cannot be missed. It reports false, and watches
// nothing, when the parent is already init (1): the process was started
// under init, or its parent died before this read.
func Watch(ctx context.Context, interval time.Duration, gone func()) bool {
	if interval <= 0 {
		interval = defaultCheckInterval
	}
	initialPPID := osGetppid()
	if initialPPID == 1 {
		return false
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if osGetppid() != initialPPID {
					gone()
					return
				}
			}
		}
	}()
	return true
}
