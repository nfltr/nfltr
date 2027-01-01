// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"os"

	"golang.org/x/sys/unix"
)

// syncFile hands a received file's data to the drive: fsync(2), which on
// macOS does not flush the drive's cache (os.File.Sync is F_FULLFSYNC, a
// cache flush per file: milliseconds each). The commit's intent record is
// synced with F_FULLFSYNC before any rename, which flushes the drive's
// whole cache, these files' data with it (fcntl(2) F_FULLFSYNC).
func syncFile(f *os.File) error { return fsyncFile(f) }

// syncedAtEnd: syncFile hands the file to the drive; the commit's
// syncStage only takes the files it did not cover.
const syncedAtEnd = true

// fsyncFile is fsync(2) (see syncFile).
func fsyncFile(f *os.File) error { return unix.Fsync(int(f.Fd())) }

// preallocate: none here (Linux only).
func preallocate(*os.File, int64) {}
