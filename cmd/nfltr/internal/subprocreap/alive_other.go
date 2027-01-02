// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package subprocreap

// Alive reports whether a process with the given pid is still running.
// Non-Unix platforms have no signal-0 probe, so a positive pid is assumed
// to still be tracked by the OS.
func Alive(pid int) bool {
	return pid > 0
}
