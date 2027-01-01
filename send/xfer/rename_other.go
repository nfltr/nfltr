// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !windows

package xfer

import (
	"os"
	"path/filepath"
)

// renameNoReplace: the Port's (SetPort), else no primitive here:
// linkRename.
func renameNoReplace(root *os.Root, old, new string) error {
	if p := thePort(); p != nil {
		return p.RenameNoReplace(filepath.Join(root.Name(), filepath.FromSlash(old)), filepath.Join(root.Name(), filepath.FromSlash(new)))
	}
	return linkRename(root, old, new)
}

func moveNoReplace(old, new string) error { return linkMove(old, new) }
