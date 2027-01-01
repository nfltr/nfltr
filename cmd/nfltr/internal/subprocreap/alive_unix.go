// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package subprocreap

import "syscall"

// Alive reports whether a process with the given pid is still in the
// process table.
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil
}
