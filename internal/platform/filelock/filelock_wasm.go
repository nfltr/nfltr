// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build wasip1 || js

package filelock

import "os"

// WASM has no cross-process file locking.
func lock(_ *os.File) error       { return nil }
func unlockFile(_ *os.File) error { return nil }
func tryLock(_ *os.File) error    { return nil }
