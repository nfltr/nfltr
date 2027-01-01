// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/internal/adapters/s3"
	"github.com/nfltr/nfltr/send/xfer"
)

func init() {
	inboxd.OtherPlace = func(dir, beside string) (inboxd.Place, bool) {
		if !s3.Is(dir) {
			return nil, false
		}
		return bucketAt(dir, beside), true
	}
}

// keptPlace is a place whose arrivals are kept as items, to send on.
type keptPlace interface {
	inboxd.Place
	// keep fills in what an item says of its files besides the offer.
	keep(id int, it *item, files []xfer.Stored) error
	// check is whether every file of it is where and what it was.
	check(it item) error
	// file is entry i of it, to send.
	file(it item, i int) xfer.File
}

// itemPlace is the place of one item, by its folder.
func itemPlace(dir, beside string) keptPlace {
	if s3.Is(dir) {
		return newBucketPlace(dir, beside)
	}
	return diskItems{inboxd.DiskPlace{Root: dir}}
}

// shownDir is a place's name for people.
func shownDir(dir string) string {
	if s3.Is(dir) {
		dir, _, _ = strings.Cut(dir, "?")
	}
	return dir
}

// diskItems are the items that lie in a directory.
type diskItems struct{ inboxd.DiskPlace }

// keep notes each file's time as the disk keeps it.
func (p diskItems) keep(_ int, it *item, _ []xfer.Stored) error {
	for i, e := range it.Entries {
		if !e.Dir {
			var err error
			if _, it.Entries[i].MTime, err = p.file(*it, i).Stat(); err != nil {
				return err
			}
		}
	}
	return nil
}

// check goes by each file's size and time.
func (p diskItems) check(it item) error {
	root, err := os.OpenRoot(p.Root)
	if err == nil {
		defer root.Close() //nolint:errcheck
	}
	for _, e := range it.Entries {
		var fi os.FileInfo
		if root != nil {
			fi, err = root.Lstat(filepath.FromSlash(e.Path))
		}
		switch {
		case errors.Is(err, os.ErrNotExist):
			return errNotAsArrived{name: e.Path, what: itemGone}
		case err != nil: // a link out of the directory in its way, too
			return errNotAsArrived{name: e.Path, what: "cannot be read"}
		case e.Dir != fi.IsDir(), !e.Dir && !fi.Mode().IsRegular(),
			!e.Dir && (fi.Size() != e.Size || fi.ModTime().UnixNano() != e.MTime):
			return errNotAsArrived{name: e.Path, what: itemChanged}
		}
	}
	return nil
}

func (p diskItems) file(it item, i int) xfer.File {
	return diskFile{p.Root, filepath.FromSlash(it.Entries[i].Path)}
}

// diskFile is the file name of an item in dir. It is opened inside dir: a
// link that was put in its way since leads nowhere else.
type diskFile struct{ dir, name string }

func (f diskFile) ID() string { return filepath.Join(f.dir, f.name) }

func (f diskFile) Stat() (size, mtime int64, err error) {
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		return 0, 0, err
	}
	defer root.Close() //nolint:errcheck
	fi, err := root.Stat(f.name)
	if err != nil {
		return 0, 0, err
	}
	return fi.Size(), fi.ModTime().UnixNano(), nil
}

func (f diskFile) Open() (xfer.FileReader, error) {
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close() //nolint:errcheck
	r, err := root.Open(f.name)
	if err != nil {
		return nil, err // never a typed nil
	}
	return r, nil
}
