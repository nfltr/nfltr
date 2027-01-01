// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package subprocreap provides helpers for terminating and checking the
// liveness of test-spawned subprocesses so integration tests cannot leak
// zombie/orphan processes.
package subprocreap

import "os"

// Reap sends a kill signal to the process with the given pid and waits for
// it to exit so test subprocesses cannot leak. It is a no-op for pid<=0 or
// pids that are already gone.
func Reap(pid int) {
	if pid <= 0 {
		return
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = proc.Kill()
	_, _ = proc.Wait()
}
