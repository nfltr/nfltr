// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build (!unix && !windows) || aix

package xfer

import (
	"errors"
	"os"
)

// lockFile: the Port's (SetPort), else none and a receive refuses rather
// than share a stage.
func lockFile(f *os.File) error {
	p := thePort()
	if p == nil {
		return errors.New("no file lock on this platform")
	}
	if !p.TryLock(f.Name()) {
		return errLocked
	}
	return nil
}

func unlockFile(f *os.File) error {
	if p := thePort(); p != nil {
		p.Unlock(f.Name())
	}
	return nil
}
