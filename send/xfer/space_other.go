// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package xfer

// freeSpace: not known here (a full disk fails the write, the stage kept).
func freeSpace(string) (int64, bool) { return 0, false }
