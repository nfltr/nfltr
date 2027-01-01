// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package xfer

import (
	"os"
	"path/filepath"
)

func moveNoReplace(old, new string) error {
	od, err := os.Open(filepath.Dir(old))
	if err != nil {
		return err
	}
	defer od.Close() //nolint:errcheck
	nd, err := os.Open(filepath.Dir(new))
	if err != nil {
		return err
	}
	defer nd.Close() //nolint:errcheck
	if err = exclusive(od, nd, filepath.Base(old), filepath.Base(new)); noExclusive(err) {
		return linkMove(old, new)
	}
	return err
}
