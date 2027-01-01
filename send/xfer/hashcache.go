// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/nfltr/nfltr/send/xfer/verified"
)

// cacheName is the tree cache's file in its directory (NewSourceFiles).
const cacheName = "nfltr-send-trees"

// cached is a file's tree as a run hashed it: kept for its ID while its
// size and mtime stay those.
type cached struct {
	Size, MTime int64
	Root        [32]byte
	Outboard    []byte
	Used        int64 // when a run last used it, Unix nanoseconds
}

// treeCache is the trees a sender hashed, by File ID, kept in one file
// so that a sender started again (an app killed and restarted) does not
// read every file again. A file whose size or mtime changed is hashed
// again; one whose mtime is not known (0) is never cached. Best effort:
// an unreadable cache is an empty one, a failed write is not an error.
// The file is JSON (encoding/gob cost nfltr's binary ~300 KB).
type treeCache struct {
	dir     string
	m       map[string]cached
	changed bool
}

func openCache(dir string) *treeCache {
	c := &treeCache{dir: dir, m: map[string]cached{}}
	b, err := os.ReadFile(filepath.Join(dir, cacheName)) // #nosec G304 -- the caller's cache directory
	if err == nil && json.Unmarshal(b, &c.m) != nil {
		c.m = map[string]cached{}
	}
	return c
}

// get is id's tree when the cache holds it for this size and mtime.
func (c *treeCache) get(id string, size, mtime int64) (verified.Tree, bool) {
	e, ok := c.m[id]
	t := verified.Tree{Root: e.Root, Size: size, Outboard: e.Outboard}
	if !ok || mtime == 0 || e.Size != size || e.MTime != mtime || !t.Valid() {
		return verified.Tree{}, false
	}
	if now := time.Now().UnixNano(); now-e.Used > int64(24*time.Hour) {
		e.Used, c.changed = now, true
		c.m[id] = e
	}
	return t, true
}

func (c *treeCache) put(id string, t verified.Tree, mtime int64) {
	if mtime == 0 {
		return
	}
	c.m[id] = cached{Size: t.Size, MTime: mtime, Root: t.Root, Outboard: t.Outboard, Used: time.Now().UnixNano()}
	c.changed = true
}

// save writes the cache, without the trees no run used for StageLife,
// replacing the file whole (a rename): a reader sees the old or the new.
func (c *treeCache) save() {
	for id, e := range c.m {
		if time.Since(time.Unix(0, e.Used)) > StageLife {
			delete(c.m, id)
			c.changed = true
		}
	}
	if !c.changed || os.MkdirAll(c.dir, 0o700) != nil { // nosemgrep: incorrect-default-permission -- a directory needs its search bit; the owner's only
		return
	}
	f, err := os.CreateTemp(c.dir, cacheName+".*")
	if err != nil {
		return
	}
	err = json.NewEncoder(f).Encode(c.m)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(c.dir, cacheName))
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
}
