// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import "sync/atomic"

// Port is the file system primitives a receive needs where the platform
// has none (js/wasm: the browser receiver gives its page's own). Unix and
// Windows have their own and never use it.
//
// TryLock takes name, a stage's lock file, exclusively without waiting
// (false: held elsewhere); Unlock releases it (spec Commit.tla Open).
// RenameNoReplace renames old to new, never replacing an existing new
// (an error satisfying errors.Is(err, fs.ErrExist)), atomically against
// a name that appears meanwhile (spec Commit.tla Rename, NoReplace); old
// and new are the receive directory's names joined with the entry's.
type Port interface {
	TryLock(name string) bool
	Unlock(name string)
	RenameNoReplace(old, new string) error
}

// Streamer is a Port whose received files leave as they are written (a
// browser's download) and cannot be read back. Streamed is how many bytes
// of the staged file name, from its first, this process's receives
// verified, wrote in order and handed on; ok false: none of them, or their
// destination is gone. Nobody else writes such a file and it goes with the
// process, so a later receive of the offer in this process keeps those
// chunks without reading them (spec/README.md, Environment assumptions):
// for a receive that was cut they are what an earlier session wrote.
type Streamer interface {
	Port
	Streamed(name string) (n int64, ok bool)
}

// streamed is the installed Port's Streamed, nil when it is no Streamer.
func streamed() func(name string) (int64, bool) {
	if s, ok := thePort().(Streamer); ok {
		return s.Streamed
	}
	return nil
}

// port is SetPort's.
var port atomic.Pointer[Port]

// SetPort installs p as the file system primitives of a platform without
// them (nil: none, and a receive there refuses rather than share a stage
// or commit a directory non-atomically); call it before the first receive.
func SetPort(p Port) { port.Store(&p) }

// thePort is the Port installed, or nil.
func thePort() Port {
	if p := port.Load(); p != nil {
		return *p
	}
	return nil
}
