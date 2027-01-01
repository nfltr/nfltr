// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package filelock

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestTryLockRefusesAHeldLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	unlock, err := TryLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(path); !errors.Is(err, ErrLocked) {
		t.Fatalf("second TryLock = %v, want ErrLocked", err)
	}
	unlock()
	again, err := TryLock(path)
	if err != nil {
		t.Fatalf("after unlock: %v", err)
	}
	again()
}
