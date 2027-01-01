// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package atomicfile

import "os"

// syncDir fsyncs dir so a rename into it survives a machine crash.
var syncDir = func(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the directory of the file the caller writes, opened only to fsync it
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
