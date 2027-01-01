// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"testing"
)

// A size is only a claim until its bytes come: the hash tree of a file (1/4096
// of it) takes memory as the sender sends it, not when a session starts it.
func TestAClaimedSizeTakesNoMemory(t *testing.T) {
	t.Parallel()
	s, _ := filesOf(t, 100, 1, "big")
	s.Manifest.Entries[0].Size = 8 << 30 // a tree of 2 MiB
	offer, err := json.Marshal(s.Manifest)
	must(t, err)
	sum := sha256.Sum256(offer)
	r, err := newReceiver(t.TempDir(), s.Manifest, [][]byte{offer}, hex.EncodeToString(sum[:]))
	must(t, err)
	defer r.close()
	f, err := r.open(0, false)
	must(t, err)
	defer f.close() //nolint:errcheck
	d := f.(*diskFile)
	if n := cap(d.tr.Outboard); n > 0 {
		t.Errorf("a started file holds %d bytes for its tree before one came", n)
	}
	must(t, d.tree(make([]byte, 4096), 0))
	if n := cap(d.tr.Outboard); n > 16<<10 {
		t.Errorf("4096 bytes of a tree came, %d are held", n)
	}
}

// Windows says that a disk is full in two ways of its own, and a person reads
// that, not of a lost connection.
func TestDiskFull(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		goos string
		err  error
		want bool
	}{
		{"windows", syscall.Errno(112), true},
		{"windows", syscall.Errno(39), true},
		{"windows", syscall.Errno(5), false},
		{"linux", syscall.ENOSPC, true},
		{"linux", syscall.Errno(112), false},
		{"windows", errors.New("disk full"), false},
	} {
		err := fmt.Errorf("x: %w", &fs.PathError{Op: "write", Path: "f", Err: c.err})
		if got := fullOn(c.goos, err); got != c.want {
			t.Errorf("%s, %v: %v, want %v", c.goos, c.err, got, c.want)
		}
	}
	if _, ok := freeSpace(os.TempDir()); !ok {
		t.Error("the free space of the temporary directory is not known")
	}
}
