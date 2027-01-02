// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !wasip1 && !js

package filelock

import (
	"errors"
	"os"
	"syscall"
)

// lock is the platform's exclusive lock. allow:wrapper (OS shim)
func lock(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }

// unlockFile releases lock. allow:wrapper (OS shim)
func unlockFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

// tryLock is lock without waiting.
func tryLock(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrLocked
	}
	return err
}
