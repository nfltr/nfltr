// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dirwatch

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"golang.org/x/sys/unix"
)

// node is a watched directory or file with its one descriptor.
type node struct {
	path string
	file bool
	tell bool        // asked for; else the directory of a file that is
	f    *os.File    // nil: no such file, or it does not open
	info fs.FileInfo // a file's, at the last look; nil: none
}

// kqueue is a watch. Once newWatcher returned only run touches the nodes
// and closes a descriptor, so none is closed twice.
type kqueue struct {
	fd     int
	nodes  []*node
	events chan string
	errs   chan error
	stop   chan struct{}
}

func newWatcher(dir string, files []string) (*Watcher, error) {
	fd, err := unix.Kqueue()
	if err != nil {
		return nil, os.NewSyscallError("kqueue", err)
	}
	k := &kqueue{fd: fd, events: make(chan string), errs: make(chan error), stop: make(chan struct{})}
	if err := k.add(dir, files); err != nil {
		k.closeAll()
		return nil, err
	}
	done := make(chan struct{})
	go func() { defer close(done); k.run() }()
	return &Watcher{Events: k.events, Errors: k.errs, close: sync.OnceFunc(func() {
		_ = k.change(0, unix.EVFILT_USER, 0, unix.NOTE_TRIGGER)
		close(k.stop) // after the trigger: run closes k.fd only then
		<-done
	})}, nil
}

func (k *kqueue) change(ident uintptr, filter int16, flags uint16, notes uint32) error {
	_, err := unix.Kevent(k.fd, []unix.Kevent_t{{Ident: uint64(ident), Filter: filter, Flags: flags, Fflags: notes}}, nil, nil)
	return os.NewSyscallError("kevent", err)
}

func (k *kqueue) add(dir string, files []string) error {
	if dir != "" {
		k.nodes = append(k.nodes, &node{path: dir, tell: true})
	}
	for _, f := range files {
		if d := filepath.Dir(f); !slices.ContainsFunc(k.nodes, func(n *node) bool { return filepath.Clean(n.path) == d }) {
			k.nodes = append(k.nodes, &node{path: d})
		}
	}
	for _, n := range k.nodes {
		if err := k.open(n); err != nil {
			return err
		}
	}
	for _, f := range files { // after their directories: a file replaced from here on has an event
		n := &node{path: f, file: true, tell: true}
		k.look(n)
		k.nodes = append(k.nodes, n)
	}
	return k.change(0, unix.EVFILT_USER, unix.EV_ADD|unix.EV_CLEAR, 0)
}

func (k *kqueue) open(n *node) (err error) {
	if n.f, err = os.OpenFile(n.path, unix.O_EVTONLY|unix.O_NONBLOCK, 0); err != nil {
		return err
	}
	return k.change(n.f.Fd(), unix.EVFILT_VNODE, unix.EV_ADD|unix.EV_CLEAR, unix.NOTE_WRITE|unix.NOTE_ATTRIB|unix.NOTE_DELETE|unix.NOTE_RENAME)
}

// look moves n's descriptor to the file its path names now and says whether
// the file changed since the last look.
func (k *kqueue) look(n *node) bool {
	was := n.info
	n.info, _ = os.Stat(n.path)
	if n.f == nil || !os.SameFile(was, n.info) {
		_ = n.f.Close()
		if n.f = nil; n.info != nil && k.open(n) == nil {
			n.info, _ = n.f.Stat() // a write after open has an event, one before is in info
		}
	}
	if was == nil || n.info == nil {
		return was != n.info
	}
	return !os.SameFile(was, n.info) || was.Size() != n.info.Size() || !was.ModTime().Equal(n.info.ModTime())
}

func (k *kqueue) run() {
	if err := k.read(); err != nil {
		select {
		case k.errs <- err:
		case <-k.stop:
		}
	}
	close(k.events)
	<-k.stop
	k.closeAll()
}

// read tells of changes until Close (nil) or an error of the kqueue.
func (k *kqueue) read() error {
	var ev [1]unix.Kevent_t // one at a time: a second could name a descriptor closed for the first
	for {
		if n, err := unix.Kevent(k.fd, nil, ev[:], nil); err == unix.EINTR || err == nil && n == 0 {
			continue
		} else if err != nil {
			return os.NewSyscallError("kevent", err)
		}
		if ev[0].Filter == unix.EVFILT_USER {
			return nil
		}
		for _, n := range k.nodes {
			changed := n.f != nil && uint64(n.f.Fd()) == ev[0].Ident
			if n.file {
				changed = k.look(n) || changed
			}
			if changed && n.tell {
				select {
				case k.events <- n.path:
				case <-k.stop:
					return nil
				}
			}
		}
	}
}

func (k *kqueue) closeAll() {
	for _, n := range k.nodes {
		_ = n.f.Close()
	}
	_ = unix.Close(k.fd)
}
