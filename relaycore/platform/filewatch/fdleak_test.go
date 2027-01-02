// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package filewatch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// openFDs counts this process's open descriptors.
func openFDs(t *testing.T) int {
	t.Helper()
	dir := "/proc/self/fd"
	if runtime.GOOS == "darwin" {
		dir = "/dev/fd"
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("cannot count descriptors: %v", err)
	}
	return len(es)
}

// TestWatchReleasesDescriptorsOnStop: a stopped Watch closes every
// descriptor it opened. fsnotify v1.9.0 on macOS (kqueue) kept one per
// watched directory entry after Close (upstream #740, fixed in v1.10.0).
func TestWatchReleasesDescriptorsOnStop(t *testing.T) {
	//serial: counts the whole process's open descriptors, which a parallel test's watchers and files would move
	dir := t.TempDir()
	for i := range 8 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprint("f", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "f0")
	before := openFDs(t)
	for range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		set := make(chan struct{}, 1)
		go func() {
			done <- Watch(ctx, path, func() {
				select {
				case set <- struct{}{}:
				default:
				}
			}, nil)
		}()
		select {
		case <-set: // the watch is set: Watch calls back once after Add
		case err := <-done: // none to have (Linux: fs.inotify.max_user_instances)
			t.Fatalf("Watch ended before its watch was set: %v", err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if after := openFDs(t); after > before+5 {
		t.Fatalf("open descriptors %d before 20 watch start/stops, %d after", before, after)
	}
}
