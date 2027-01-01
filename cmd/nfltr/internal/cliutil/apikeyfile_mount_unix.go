// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || freebsd

package cliutil

import (
	"os"

	"golang.org/x/sys/unix"
)

// readOnlyMount reports f on a file system mounted read-only.
func readOnlyMount(f *os.File) bool {
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil { // #nosec G115 -- a file descriptor fits an int
		return false
	}
	return uint64(st.Flags)&readOnlyFlag != 0 // #nosec G115 -- flag bits
}
