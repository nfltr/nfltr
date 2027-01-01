// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package ppidwatch

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// OwnerPidEnv names a process whose exit ends a detached nfltr daemon (the
// embedded relay, a local node). Such a daemon runs in its own session and
// its parent exits at once by design, so its parent cannot be watched.
// Test harnesses set it to their own pid so nothing they start outlives
// them, even when a timeout or panic skips their cleanups.
const OwnerPidEnv = "NFLTR_OWNER_PID"

// CancelWhenOwnerExits starts a watch that calls cancel once the process
// named by OwnerPidEnv is gone. Unset, it does nothing; a malformed value is
// an error. Probes are one signal-0 syscall per second.
func CancelWhenOwnerExits(ctx context.Context, cancel context.CancelFunc) error {
	raw := strings.TrimSpace(os.Getenv(OwnerPidEnv))
	if raw == "" {
		return nil
	}
	pid, err := strconv.Atoi(raw)
	if err != nil || pid <= 0 {
		return fmt.Errorf("%s=%q: want a process id", OwnerPidEnv, raw)
	}
	go watchOwner(ctx, pid, time.Second, cancel)
	return nil
}

func watchOwner(ctx context.Context, pid int, every time.Duration, cancel context.CancelFunc) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !processAlive(pid) {
				cancel()
				return
			}
		}
	}
}

// TerminateWhenOwnerExits sends this process SIGTERM once the process named
// by OwnerPidEnv is gone, so a command stops as it does for its operator's
// signal (`nfltr up` stops its services, `nfltr pipe` ends its session), and
// exits it if it still runs grace later. For commands that own no context
// to cancel; unset, it does nothing. allow:wrapper
func TerminateWhenOwnerExits(grace time.Duration) error {
	return CancelWhenOwnerExits(context.Background(), func() {
		if p, err := os.FindProcess(os.Getpid()); err == nil {
			_ = p.Signal(syscall.SIGTERM)
		}
		time.AfterFunc(grace, func() { osExit(1) })
	})
}
