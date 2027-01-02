// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package crashfs is an in-memory orgaudit.FS with crash semantics, for
// tests: Crash keeps only what was fsynced (a file's bytes by its Sync, a
// create, rename or remove by its directory's SyncDir), as POSIX allows
// a power loss to. A write can be cut short and a sync can fail.
package crashfs

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
)

type inode struct{ data, synced []byte }

// FS is the fake; its zero value is empty and ready.
type FS struct {
	mu        sync.Mutex
	live      map[string]*inode // names as the running process sees them
	durable   map[string]*inode // names a crash keeps
	writeFail error
	syncFail  error
}

var _ orgaudit.FS = (*FS)(nil)

func (x *FS) init() {
	if x.live == nil {
		x.live, x.durable = map[string]*inode{}, map[string]*inode{}
	}
}

// Crash drops everything not fsynced; open files are left stale.
func (x *FS) Crash() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.init()
	x.live = map[string]*inode{}
	for n, i := range x.durable {
		i.data = slices.Clone(i.synced)
		x.live[n] = i
	}
}

// FailWrite makes the next Write write half its bytes and return err.
func (x *FS) FailWrite(err error) { x.mu.Lock(); x.writeFail = err; x.mu.Unlock() }

// FailSync makes the next file Sync return err without syncing.
func (x *FS) FailSync(err error) { x.mu.Lock(); x.syncFail = err; x.mu.Unlock() }

// ReadFile is name's bytes as the running process sees them.
func (x *FS) ReadFile(name string) ([]byte, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	i := x.live[name]
	if i == nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return slices.Clone(i.data), nil
}

// WriteFile makes name hold data, durably (a test's starting state).
func (x *FS) WriteFile(name string, data []byte) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.init()
	i := &inode{data: slices.Clone(data), synced: slices.Clone(data)}
	x.live[name], x.durable[name] = i, i
}

func (x *FS) OpenFile(name string, flag int, _ os.FileMode) (orgaudit.File, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.init()
	i := x.live[name]
	switch {
	case i != nil && flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrExist}
	case i == nil && flag&os.O_CREATE == 0:
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	case i == nil:
		i = &inode{}
		x.live[name] = i
	}
	if flag&os.O_TRUNC != 0 {
		i.data = nil
	}
	return &file{x: x, i: i, name: name, flag: flag}, nil
}

func (x *FS) Rename(oldpath, newpath string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.init()
	i := x.live[oldpath]
	if i == nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: fs.ErrNotExist}
	}
	x.live[newpath] = i
	delete(x.live, oldpath)
	return nil
}

func (x *FS) Remove(name string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.init()
	if x.live[name] == nil {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrNotExist}
	}
	delete(x.live, name)
	return nil
}

// SyncDir makes dir's names as they are now the ones a crash keeps.
func (x *FS) SyncDir(dir string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.init()
	for n := range x.durable {
		if filepath.Dir(n) == dir && x.live[n] == nil {
			delete(x.durable, n)
		}
	}
	for n, i := range x.live {
		if filepath.Dir(n) == dir {
			x.durable[n] = i
		}
	}
	return nil
}

type file struct {
	x    *FS
	i    *inode
	name string
	flag int
	off  int64
}

func (f *file) ReadAt(p []byte, off int64) (int, error) {
	f.x.mu.Lock()
	defer f.x.mu.Unlock()
	if off >= int64(len(f.i.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.i.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *file) Write(p []byte) (int, error) {
	f.x.mu.Lock()
	defer f.x.mu.Unlock()
	if f.flag&(os.O_WRONLY|os.O_RDWR) == 0 {
		return 0, errors.New("crashfs: not open for writing")
	}
	err := f.x.writeFail
	f.x.writeFail = nil
	if err != nil {
		p = p[:len(p)/2]
	}
	if f.flag&os.O_APPEND != 0 {
		f.off = int64(len(f.i.data))
	}
	if gap := f.off - int64(len(f.i.data)); gap > 0 {
		f.i.data = append(f.i.data, make([]byte, gap)...)
	}
	end := f.off + int64(len(p))
	if end > int64(len(f.i.data)) {
		f.i.data = append(f.i.data, make([]byte, end-int64(len(f.i.data)))...)
	}
	copy(f.i.data[f.off:], p)
	f.off = end
	return len(p), err
}

func (f *file) Truncate(size int64) error {
	f.x.mu.Lock()
	defer f.x.mu.Unlock()
	if size < int64(len(f.i.data)) {
		f.i.data = f.i.data[:size]
	} else {
		f.i.data = append(f.i.data, make([]byte, size-int64(len(f.i.data)))...)
	}
	return nil
}

func (f *file) Sync() error {
	f.x.mu.Lock()
	defer f.x.mu.Unlock()
	if err := f.x.syncFail; err != nil {
		f.x.syncFail = nil
		return err
	}
	f.i.synced = bytes.Clone(f.i.data)
	return nil
}

func (f *file) Stat() (os.FileInfo, error) {
	f.x.mu.Lock()
	defer f.x.mu.Unlock()
	return info{name: filepath.Base(f.name), size: int64(len(f.i.data))}, nil
}

func (f *file) Close() error { return nil }

type info struct {
	name string
	size int64
}

func (i info) Name() string       { return i.name }
func (i info) Size() int64        { return i.size }
func (i info) Mode() fs.FileMode  { return 0o600 }
func (i info) ModTime() time.Time { return time.Time{} }
func (i info) IsDir() bool        { return false }
func (i info) Sys() any           { return nil }
