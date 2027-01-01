// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package filelock holds an exclusive advisory lock on a file across
// processes (and across goroutines of one process: each Lock opens its own
// descriptor).
package filelock

import (
	"errors"
	"fmt"
	"os"
)

// ErrLocked: TryLock found the lock held (by another process, or another
// descriptor of this one).
var ErrLocked = errors.New("held by another holder")

// Lock creates path if needed and blocks until the caller holds its
// exclusive lock. unlock releases it.
func Lock(path string) (unlock func(), err error) { return acquire(path, lock) }

// TryLock is Lock without waiting: ErrLocked (wrapped) when another holder
// has it.
func TryLock(path string) (unlock func(), err error) { return acquire(path, tryLock) }

func acquire(path string, take func(*os.File) error) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	if err := take(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("acquire lock %s: %w", path, err)
	}
	return func() { _ = unlockFile(f); _ = f.Close() }, nil
}
