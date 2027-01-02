// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package atomicfile replaces files atomically without a shared temp name.
package atomicfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ErrDirNotSynced: Write renamed the new content over path (every process
// reads it now) but the directory fsync after the rename failed, so a
// machine crash may still bring the old content back. A caller must not
// treat the write as not done (the orch plugin's spec/hub/README.md).
var ErrDirNotSynced = errors.New("renamed, directory not synced")

// Test seams: they record the order of the durability steps.
var (
	syncFile = func(f *os.File) error { return f.Sync() }
	rename   = os.Rename
	link     = os.Link
)

// Write replaces path with data: it writes a private temp file in path's
// directory, chmods it to perm, and renames it over path. Concurrent writers
// of one path each use their own temp file, so a rename never takes another
// writer's file away or publishes its half-written bytes; readers see the old
// or the new content. The temp file is removed on any error. The directory
// must exist. Write is durable when it returns nil: the temp file is fsynced
// before the rename and the directory after it (where the platform allows),
// so a machine crash leaves the old or the new content, never an empty file,
// and a caller may acknowledge remote state once Write returns.
func Write(path string, data []byte, perm os.FileMode) error {
	return WriteFrom(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteFrom is Write with the content streamed by fill into the temp file
// (a download too large to hold in memory). A fill error, such as a checksum
// mismatch, keeps the old file and removes the temp file.
func WriteFrom(path string, perm os.FileMode, fill func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = fill(f)
	if err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, perm)
	}
	if err == nil {
		err = rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %w", ErrDirNotSynced, err)
	}
	return nil
}

// WriteNew creates path with data (perm) unless a file is already there,
// which it keeps: a key file several processes may make at once. The file
// appears whole or not at all (written aside, fsynced, then linked into
// place), so a reader never sees it empty or half written; the first
// writer's content wins.
func WriteNew(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	_, err = f.Write(data)
	if err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, perm)
	}
	if err == nil {
		if err = link(tmp, path); errors.Is(err, os.ErrExist) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %w", ErrDirNotSynced, err)
	}
	return nil
}

// SyncDir fsyncs dir so a file created, appended or renamed in it survives
// a machine crash (a no-op where the platform cannot sync a directory).
func SyncDir(dir string) error { return syncDir(dir) }

// Rename renames from to to (a file or a directory) and fsyncs the
// directory it entered, then the one it left when that is another, so the
// move survives a machine crash once Rename returns nil. A rename error
// moves nothing; a directory sync error is ErrDirNotSynced: the move is
// done (every process sees it) but a crash may still undo it.
func Rename(from, to string) error {
	if err := rename(from, to); err != nil {
		return err
	}
	dirs := []string{filepath.Dir(to)}
	if d := filepath.Dir(from); d != dirs[0] {
		dirs = append(dirs, d)
	}
	for _, d := range dirs {
		if err := syncDir(d); err != nil {
			return fmt.Errorf("%w: %w", ErrDirNotSynced, err)
		}
	}
	return nil
}
