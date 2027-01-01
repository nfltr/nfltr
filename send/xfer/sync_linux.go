// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"os"

	"golang.org/x/sys/unix"
)

// syncFile starts the writeback of a received file's data and returns
// (sync_file_range(2) SYNC_FILE_RANGE_WRITE; best effort): the files
// already written are on their way while the next arrive, and syncStage's
// fsync of each mostly waits for the journal.
func syncFile(f *os.File) error {
	_ = unix.SyncFileRange(int(f.Fd()), 0, 0, unix.SYNC_FILE_RANGE_WRITE)
	return nil
}

// syncedAtEnd: syncFile does not make a file durable here; the commit
// fsyncs every file of the offer (syncStage).
const syncedAtEnd = false

// fsyncFile is fsync(2).
func fsyncFile(f *os.File) error { return unix.Fsync(int(f.Fd())) }

// preallocate reserves the blocks of a file about to be written whole
// (fallocate(2) FALLOC_FL_KEEP_SIZE: its size unchanged, what is not
// written reads as zeros), so the writers allocate nothing; best effort
// (a file system without it allocates as it writes). BenchmarkStripedWrite
// (ext4): with writeLock, 1.47 -> 0.58 CPU s per GiB.
func preallocate(f *os.File, size int64) {
	if size > 0 {
		_ = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, size)
	}
}
