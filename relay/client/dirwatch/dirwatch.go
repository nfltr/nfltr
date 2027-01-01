// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package dirwatch tells when a directory's entries or a file change,
// without polling. Linux and Windows use fsnotify. macOS has its own watch:
// fsnotify there holds a descriptor of every file in the directory, and its
// Close can close a number that the process has given to another file since
// (v1.10.1; TestCloseLeavesOtherFilesOpen).
package dirwatch

// Watcher is a running watch. Read Events and Errors until Close.
type Watcher struct {
	// Events has the path, as given to New or Files, that may have changed. It is
	// closed when the watch ends, by Close or because it failed.
	Events <-chan string
	// Errors has what went wrong; a change may have been missed.
	Errors <-chan error
	close  func()
}

// New watches the directory dir and files as Files does. dir changes when an
// entry is created, removed or renamed; a write into a file that is there
// already may not count: name the file for that.
func New(dir string, files ...string) (*Watcher, error) { return newWatcher(dir, files) }

// Files watches files. One may be missing, but not its directory. It changes
// when it is written, replaced, created or removed, or when a Kubernetes
// ConfigMap swaps the directory it points into.
func Files(files ...string) (*Watcher, error) { return newWatcher("", files) }

// Close ends the watch and returns once its descriptors are closed.
func (w *Watcher) Close() { w.close() }
