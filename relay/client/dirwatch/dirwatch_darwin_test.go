// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dirwatch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestCloseLeavesOtherFilesOpen: watchers close while the files they watch
// are replaced, and every file other goroutines hold open stays theirs.
// fsnotify v1.10.1 closed a descriptor twice there, the second time a
// file's that got the number in between ("bad file descriptor").
func TestCloseLeavesOtherFilesOpen(t *testing.T) {
	//serial: a second close hits any descriptor of the process
	//realclock: the race is the kernel's and the scheduler's
	root := t.TempDir()
	end := time.Now().Add(10 * time.Second)
	var broken, watchers atomic.Int64
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for time.Now().Before(end) {
				f, err := os.Create(filepath.Join(root, fmt.Sprint("held", g)))
				if err != nil {
					continue
				}
				time.Sleep(50 * time.Microsecond)
				_, werr := f.Write([]byte("x"))
				if err := errors.Join(werr, f.Close()); errors.Is(err, syscall.EBADF) && broken.Add(1) < 4 {
					t.Log(err)
				}
			}
		})
	}
	for g := range 8 {
		dir := filepath.Join(root, fmt.Sprint("dir", g))
		must(t, os.Mkdir(dir, 0o700))
		var paths []string
		for i := range 5 {
			paths = append(paths, filepath.Join(dir, fmt.Sprint(i)))
			must(t, os.WriteFile(paths[i], nil, 0o600))
		}
		wg.Go(func() {
			for n := 0; time.Now().Before(end); n++ {
				w, err := New(dir, paths...)
				if errors.Is(err, syscall.EBADF) {
					broken.Add(1)
				}
				if err != nil {
					continue
				}
				watchers.Add(1)
				var use sync.WaitGroup
				use.Go(func() {
					for range w.Events {
					}
				})
				use.Go(func() {
					for _, p := range paths {
						_ = os.WriteFile(p+"n", nil, 0o600)
						_ = os.Rename(p+"n", p)
					}
				})
				time.Sleep(time.Duration(n%20) * 20 * time.Microsecond)
				w.Close()
				use.Wait()
			}
		})
	}
	wg.Wait()
	t.Logf("%d watchers", watchers.Load())
	if n := broken.Load(); n > 0 {
		t.Fatalf("%d files of others closed by %d watchers", n, watchers.Load())
	}
}
