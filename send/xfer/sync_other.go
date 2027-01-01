// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package xfer

import "os"

// syncFile puts a received file on stable storage (FlushFileBuffers on
// Windows, fsync elsewhere), before the commit can begin.
func syncFile(f *os.File) error { return f.Sync() }

// syncedAtEnd: syncFile makes the file durable; the commit's syncStage
// only takes the files it did not cover.
const syncedAtEnd = true

// fsyncFile is syncFile.
func fsyncFile(f *os.File) error { return f.Sync() }

// preallocate: none here (Linux only).
func preallocate(*os.File, int64) {}
