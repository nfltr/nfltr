// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package xfer

import "golang.org/x/sys/unix"

// freeSpace is the bytes an unprivileged writer may still use on dir's
// file system (statfs(2) f_bavail); ok false: not known.
func freeSpace(dir string) (int64, bool) {
	var st unix.Statfs_t
	if unix.Statfs(dir, &st) != nil {
		return 0, false
	}
	n := uint64(st.Bavail) * uint64(st.Bsize) // #nosec G115 -- a block size is positive
	return int64(min(n, 1<<62)), true         // #nosec G115 -- bounded
}
