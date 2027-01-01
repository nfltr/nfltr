// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// moveFileEx is windows.MoveFileEx (a test records its flags).
var moveFileEx = windows.MoveFileEx

// moveFlags: no MOVEFILE_REPLACE_EXISTING (an existing name is refused),
// and MOVEFILE_WRITE_THROUGH, so the move is on disk when it returns:
// syncDir cannot sync a directory on Windows, and the receiver answers OK
// (the sender exits, the user reads "received") right after the renames.
const moveFlags = windows.MOVEFILE_WRITE_THROUGH

// renameNoReplace: MoveFileEx without MOVEFILE_REPLACE_EXISTING, which
// os.Rename passes (it replaces an existing file). MoveFileEx takes paths:
// the two are root's name joined with names root has already resolved
// (the stage's, and a top-level name), so root's confinement holds unless
// the receiving directory itself is swapped meanwhile.
func renameNoReplace(root *os.Root, old, new string) error {
	if _, err := root.Lstat(old); err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(filepath.Join(root.Name(), filepath.FromSlash(old)))
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(filepath.Join(root.Name(), filepath.FromSlash(new)))
	if err != nil {
		return err
	}
	if err := moveFileEx(from, to, moveFlags); err != nil {
		return &os.LinkError{Op: "rename", Old: old, New: new, Err: err}
	}
	return nil
}

func moveNoReplace(old, new string) error {
	from, err := windows.UTF16PtrFromString(old)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(new)
	if err != nil {
		return err
	}
	return moveFileEx(from, to, moveFlags)
}
