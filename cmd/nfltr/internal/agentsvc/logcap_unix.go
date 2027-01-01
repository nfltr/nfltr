// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package agentsvc

import (
	"os"

	"golang.org/x/sys/unix"
)

// appendOnly makes every write to f go to its end, wherever that is by then.
func appendOnly(f *os.File) error {
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_SETFL, flags|unix.O_APPEND)
	}
	return err
}
