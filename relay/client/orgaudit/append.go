// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgaudit

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// FS is the file system AppendLines writes through: OS, or a test's
// crash-semantics fake (orgaudit/crashfs).
type FS interface {
	OpenFile(name string, flag int, perm os.FileMode) (File, error)
	Rename(oldpath, newpath string) error
	Remove(name string) error
	SyncDir(dir string) error
}

// File is an open file of an FS (*os.File is one).
type File interface {
	io.ReaderAt
	io.Writer
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
	Sync() error
	Close() error
}

// OS is the operating system's file system.
var OS FS = osFS{}

type osFS struct{}

func (osFS) OpenFile(name string, flag int, perm os.FileMode) (File, error) {
	return os.OpenFile(name, flag, perm) // #nosec G304 -- the caller's own file
}
func (osFS) Rename(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }
func (osFS) Remove(name string) error             { return os.Remove(name) }
func (osFS) SyncDir(dir string) error             { return syncDir(dir) }

// AppendLines appends lines (whole lines, each ending in '\n') to path
// (made 0600) durably: under the file's lock, a last line a crash cut
// short is cut off first (it was never taken, and a line appended to it
// would be lost with it), then lines are written and fsynced, and the
// directory is fsynced when the file was empty. On an error the file is
// cut back to its lines before the call, and nothing may be taken.
func AppendLines(fsys FS, path string, lines []byte) (err error) {
	f, err := openLocked(fsys, path)
	if err != nil {
		return err
	}
	defer func() {
		if of, ok := f.(*os.File); ok {
			_ = unlockFile(of)
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	end, size, err := wholeLines(f)
	if err != nil {
		return err
	}
	if end < size {
		if err := f.Truncate(end); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
	}
	if _, err = f.Write(lines); err == nil {
		err = f.Sync()
	}
	if err != nil {
		return errors.Join(err, f.Truncate(end))
	}
	if end == 0 {
		return fsys.SyncDir(filepath.Dir(path))
	}
	return nil
}

// openLocked opens path (made 0600) and takes its lock, against the
// machine's other processes too: of the file that is there once the lock is
// held, since CompactLines may have replaced it meanwhile.
func openLocked(fsys FS, path string) (File, error) {
	for {
		f, err := fsys.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return nil, err
		}
		of, ok := f.(*os.File)
		if !ok {
			return f, nil
		}
		if err := lock(of); err != nil {
			return nil, errors.Join(err, f.Close())
		}
		held, err := of.Stat()
		if err != nil {
			return nil, errors.Join(err, f.Close())
		}
		if there, err := os.Stat(path); err == nil && os.SameFile(held, there) {
			return f, nil
		}
		_ = unlockFile(of)
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
}

// CompactLines rewrites path without the whole lines drop names, durably: it
// is written aside and put in the file's place under the file's lock, so a
// crash leaves the one or the other and a line another process appends
// (AppendLines) is in the file that stays. DropLines keeps the file's
// length; this one is for a file that would grow for ever. Windows does not
// put a file in the place of an open one: errors.ErrUnsupported there.
func CompactLines(path string, drop func(line []byte) bool) (err error) {
	if runtime.GOOS == "windows" {
		return errors.ErrUnsupported
	}
	f, err := openLocked(OS, path)
	if err != nil {
		return err
	}
	defer func() {
		_ = unlockFile(f.(*os.File))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	b, err := os.ReadFile(path) // #nosec G304 -- the caller's own file
	if err != nil {
		return err
	}
	var kept []byte
	for l := range bytes.Lines(b) {
		if bytes.HasSuffix(l, []byte("\n")) && !drop(bytes.TrimSuffix(l, []byte("\n"))) {
			kept = append(kept, l...)
		}
	}
	return writeFile(path, kept, 0o600)
}

// wholeLines is where f's last '\n' ends (0: none) and f's size.
func wholeLines(f File) (end, size int64, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	size = fi.Size()
	buf := make([]byte, 4096)
	for off := size; off > 0; {
		n := min(off, int64(len(buf)))
		off -= n
		if _, err := f.ReadAt(buf[:n], off); err != nil && err != io.EOF {
			return 0, 0, err
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return off + int64(i) + 1, size, nil
		}
	}
	return 0, size, nil
}

// DropLines blanks each whole line of path that drop takes, in place and
// under the file's lock, durably: spaces of its length, which a reader of
// JSON lines passes over, so no line appended meanwhile is lost. No file
// is no error.
func DropLines(path string, drop func(line []byte) bool) (err error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600) // #nosec G304 -- the caller's own file
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	if err := lock(f); err != nil {
		return err
	}
	defer func() { _ = unlockFile(f) }()
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	at := int64(0)
	for line := range bytes.Lines(data) {
		body := bytes.TrimSuffix(line, []byte("\n"))
		if len(body) > 0 && drop(body) {
			if _, err := f.WriteAt(bytes.Repeat([]byte(" "), len(body)), at); err != nil {
				return err
			}
		}
		at += int64(len(line))
	}
	return f.Sync()
}
