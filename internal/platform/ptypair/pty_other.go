// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package ptypair

import (
	"errors"
	"os"
)

// Open is not supported on this platform.
func Open() (master, slave *os.File, err error) {
	return nil, nil, errors.New("PTY not supported on this platform")
}
