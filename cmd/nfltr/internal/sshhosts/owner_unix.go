// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sshhosts

import (
	"io/fs"
	"os"
	"syscall"
)

// ownedByUs: replacing the file by a rename leaves its owner as it is.
func ownedByUs(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return !ok || int(st.Uid) == os.Geteuid()
}
