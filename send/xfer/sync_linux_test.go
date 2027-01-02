// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

// The commit puts the offer's files on stable storage, each of them and
// nothing else: unrelated dirty data on the file system (another
// program's file being written in the receiving directory) is not synced
// with them (no syncfs(2)).
func TestCommitSyncsOnlyTheOffersFiles(t *testing.T) {
	//serial: sets a package-level test hook (fsyncName); parallel once it is per receive
	src := tree(t, 1<<20)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	other, err := os.Create(filepath.Join(dst, "unrelated.log"))
	must(t, err)
	defer other.Close()                       //nolint:errcheck
	_, err = other.Write(make([]byte, 1<<20)) // dirty, never synced
	must(t, err)
	var mu sync.Mutex
	var synced []string
	defer func(f func(*os.Root, string) error) { fsyncName = f }(fsyncName)
	fsyncName = func(sr *os.Root, name string) error {
		mu.Lock()
		synced = append(synced, name)
		mu.Unlock()
		return nil
	}
	if sr, rr := session(t, s, dst, 0); sr.err != nil || !rr.a.OK {
		t.Fatalf("sender %+v, receiver %+v", sr, rr)
	}
	slices.Sort(synced)
	if want := []string{"data/big.bin", "data/sub/small.txt"}; !slices.Equal(synced, want) {
		t.Fatalf("synced %q, want %q", synced, want)
	}
}
