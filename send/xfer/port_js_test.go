// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package xfer

import (
	"errors"
	"io/fs"
	"os"
	"sync"
	"testing"
)

// memPort is a Port over one process's names (what a browser page, whose
// file system is its own, installs): its rename checks then renames under
// one lock, atomic since nothing else writes that file system.
type memPort struct {
	mu   sync.Mutex
	held map[string]bool
}

func (m *memPort) TryLock(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held[name] {
		return false
	}
	m.held[name] = true
	return true
}

func (m *memPort) Unlock(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.held, name)
}

func (m *memPort) RenameNoReplace(old, new string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := os.Lstat(new); err == nil {
		return &os.LinkError{Op: "rename", Old: old, New: new, Err: fs.ErrExist}
	}
	return os.Rename(old, new)
}

func openRoot(t *testing.T) *os.Root {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// TestPortStageLock (js/wasm, make check): without a Port a receive
// refuses to share a stage it cannot lock; with one, a stage held is
// StageBusyError until released.
func TestPortStageLock(t *testing.T) {
	t.Parallel()
	root := openRoot(t)
	if err := root.Mkdir("st", 0o700); err != nil {
		t.Fatal(err)
	}
	SetPort(nil)
	if lk, err := lockStage(root, "st"); err == nil {
		release(lk)
		t.Fatal("a stage locked with no Port installed")
	}
	SetPort(&memPort{held: map[string]bool{}})
	defer SetPort(nil)
	a, err := lockStage(root, "st")
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	var busy *StageBusyError
	if b, err := lockStage(root, "st"); !errors.As(err, &busy) {
		release(b)
		t.Fatalf("second lock while held: %v, want StageBusyError", err)
	}
	release(a)
	b, err := lockStage(root, "st")
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	release(b)
}

// TestPortRename (js/wasm, make check): without a Port a directory commit
// is refused (ErrNoAtomicRename); with one, a directory is renamed into
// place, and an existing name is never replaced.
func TestPortRename(t *testing.T) {
	t.Parallel()
	root := openRoot(t)
	for _, d := range []string{"stage", "stage/dir", "taken"} {
		if err := root.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	SetPort(nil)
	if err := renameNoReplace(root, "stage/dir", "dir"); !errors.Is(err, ErrNoAtomicRename) {
		t.Fatalf("a directory renamed with no Port: %v, want ErrNoAtomicRename", err)
	}
	SetPort(&memPort{held: map[string]bool{}})
	defer SetPort(nil)
	if err := renameNoReplace(root, "stage/dir", "dir"); err != nil {
		t.Fatalf("a directory renamed through the Port: %v", err)
	}
	if fi, err := root.Lstat("dir"); err != nil || !fi.IsDir() {
		t.Fatalf("dir after the rename: %v", err)
	}
	if err := renameNoReplace(root, "dir", "taken"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("a rename onto an existing name: %v, want fs.ErrExist", err)
	}
}
