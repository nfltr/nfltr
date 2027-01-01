// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import "golang.org/x/sys/windows"

// freeSpace is the bytes this user may still use on dir's volume
// (GetDiskFreeSpaceEx, a quota counted); ok false: not known.
func freeSpace(dir string) (int64, bool) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, false
	}
	var free uint64
	if windows.GetDiskFreeSpaceEx(p, &free, nil, nil) != nil {
		return 0, false
	}
	return int64(min(free, 1<<62)), true // #nosec G115 -- bounded
}
