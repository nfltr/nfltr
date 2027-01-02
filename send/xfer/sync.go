// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"errors"
	"os"
	"sync"
)

// syncStage puts files (names, in the stage) on stable storage before
// the commit's intent record: the offer's every file on Linux, elsewhere
// those whose last write the end's syncFile did not cover (a session cut
// after a file's last chunk, before its end; a file the stage held from
// before): an fsync(2) of each, up to syncers at once (a journaling file system commits the ones waiting
// together). Only ours: not syncfs(2), which would also wait for every
// other program's pending writes on the file system (measured on ext4:
// 1.6 s for a commit of 15 ms after 10 GiB of unrelated writes).
func syncStage(sr *os.Root, names []string) error {
	work := make(chan string)
	errs := make(chan error, syncers)
	var wg sync.WaitGroup
	for range min(syncers, len(names)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var first error
			for name := range work {
				if err := fsyncName(sr, name); err != nil && first == nil {
					first = err
				}
			}
			errs <- first
		}()
	}
	for _, name := range names {
		work <- name
	}
	close(work)
	wg.Wait()
	close(errs)
	var err error
	for e := range errs {
		err = errors.Join(err, e)
	}
	return err
}

// syncers bounds the fsyncs at once.
const syncers = 32

// fsyncName is an fsync(2) of the file name in sr (a test counts them),
// opened for writing (Windows flushes only a file open for writing).
var fsyncName = func(sr *os.Root, name string) error {
	f, err := sr.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	err = fsyncFile(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
