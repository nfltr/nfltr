// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"errors"
	"fmt"
	"os"
	"path"
	"runtime"
	"strings"
	"syscall"
)

// renameNoReplace renames old to new inside root, never replacing an
// existing new (spec Commit.tla Rename, NoReplace): an existing new is an
// error satisfying errors.Is(err, fs.ErrExist). Each platform's primitive
// is in rename_<goos>.go; it works on directories opened through root and
// base names, so root's confinement holds (a name resolved through root,
// the last component never followed).

// at opens name's directory through root and returns it with name's base.
func at(root *os.Root, name string) (*os.File, string, error) {
	d, err := root.Open(path.Dir(name))
	return d, path.Base(name), err
}

// renameAt is the primitive over two directories opened through root.
func renameAt(root *os.Root, old, new string, prim func(od, nd *os.File, ob, nb string) error) error {
	od, ob, err := at(root, old)
	if err != nil {
		return err
	}
	defer od.Close() //nolint:errcheck
	nd, nb, err := at(root, new)
	if err != nil {
		return err
	}
	defer nd.Close() //nolint:errcheck
	if err := prim(od, nd, ob, nb); err != nil {
		return &os.LinkError{Op: "rename", Old: old, New: new, Err: err}
	}
	return nil
}

// linkRename is the fallback where no primitive exists or a file system
// refuses it: a file is linked (link fails on an existing name) and its
// old name removed; a directory cannot be linked, and a check then rename
// would not be atomic against a name that appears between the two, so its
// rename is refused (ErrNoAtomicRename).
func linkRename(root *os.Root, old, new string) error {
	fi, err := root.Lstat(old)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return &os.LinkError{Op: "rename", Old: old, New: new, Err: ErrNoAtomicRename}
	}
	if err := root.Link(old, new); err != nil {
		return err
	}
	return root.Remove(old)
}

// MoveNoReplace renames old to new, in any two directories of one file
// system, never replacing what new is by then (fs.ErrExist): a look and then a
// rename would replace what came between the two.
func MoveNoReplace(old, new string) error {
	if err := moveNoReplace(old, new); err != nil {
		return &os.LinkError{Op: "rename", Old: old, New: new, Err: err}
	}
	return nil
}

// OtherDisk is whether err is a rename's from one file system to another.
func OtherDisk(err error) bool {
	no, ok := errors.AsType[syscall.Errno](err)
	return errors.Is(err, syscall.EXDEV) || ok && runtime.GOOS == "windows" && no == 17 // ERROR_NOT_SAME_DEVICE
}

// linkMove is linkRename of two paths.
func linkMove(old, new string) error {
	fi, err := os.Lstat(old)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return ErrNoAtomicRename
	}
	if err := os.Link(old, new); err != nil {
		return err
	}
	return os.Remove(old)
}

// askMove refuses an offer whose files or folders the disk of root's stage has
// no such rename for (exFAT on a Mac: no exclusive rename, no hard link),
// before a byte is asked for: the commit would fail once all of it is here.
func askMove(root *os.Root, stage string, es []Entry, move func(root *os.Root, old, new string) error) (err error) {
	file, dir := false, false
	for _, e := range es {
		top := !e.Dir && !strings.Contains(e.Path, "/")
		file, dir = file || top, dir || !top
	}
	at := path.Join(stage, probeName)
	if err := root.Mkdir(at, 0o700); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.RemoveAll(at)) }()
	if file {
		if err := root.WriteFile(path.Join(at, "f"), nil, 0o600); err != nil {
			return err
		}
		if err := move(root, path.Join(at, "f"), path.Join(at, "g")); err != nil {
			return fmt.Errorf("%w (%w)", ErrNoSafeMove, err)
		}
	}
	if dir {
		if err := root.Mkdir(path.Join(at, "d"), 0o700); err != nil {
			return err
		}
		if err := move(root, path.Join(at, "d"), path.Join(at, "e")); err != nil {
			return fmt.Errorf("%w (%w)", ErrNoSafeMove, err)
		}
	}
	return nil
}

// ErrNoSafeMove is an offer refused because of the disk it would land on.
var ErrNoSafeMove = errors.New("the disk of the receiving directory cannot put a file in place without the risk of replacing another (exFAT cannot): receive into a directory on another disk, then copy the files there")
