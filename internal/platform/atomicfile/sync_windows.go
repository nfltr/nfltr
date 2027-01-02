// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package atomicfile

// syncDir is a no-op: Windows cannot open a directory for Sync; NTFS
// journals the rename metadata.
var syncDir = func(string) error { return nil }
