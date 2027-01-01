// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/send/xfer"
)

// Place is where an inbox keeps what arrives: a directory (diskPlace) or
// object storage (bucketPlace). A grant's
// transfers are in top/folder, one folder each.
type Place interface {
	// Take waits until there is a place for t, one more receive, until done is
	// called, on k of the sessions its sender asks for. Its error is a
	// *xfer.Refusal, or ctx's.
	Take(ctx context.Context, sessions int, t *Turn) (k int, done func(), err error)
	// Into makes r's files land in top/folder, or for a member (both "") in
	// the place itself, and in say where that is.
	Into(r *xfer.Receiving, top, folder string, n PlaceNote, in *Landed)
	// Held is what the files in top take, without the folders in parts.
	Held(top string, parts map[string]bool) (int64, error)
	// Placed is whether folder's files are in place though its grant's state
	// does not say so (the process ended in between).
	Placed(top, folder string) bool
	// Drop deletes what arrived of folder's transfer and is not in place;
	// what is in place stays.
	Drop(top, folder string) error
}

// PlaceNote is whose transfer it is, for a place whose files the next process
// may have to put in place without the sender.
type PlaceNote struct {
	Sender   string `json:"sender"`
	Grant    string `json:"grant,omitempty"`    // its id; "": a member's
	Transfer string `json:"transfer,omitempty"` // the grant's transferKey
}

// OtherPlace is the place of a setting that names no directory (nil, or false:
// it names one).
var OtherPlace func(dir, beside string) (Place, bool)

// PlaceOf is the inbox's place, by its setting. beside is the directory of the
// items.
func PlaceOf(dir, beside string) Place {
	if OtherPlace != nil {
		if p, ok := OtherPlace(dir, beside); ok {
			return p
		}
	}
	return DiskPlace{dir}
}

// DiskPlace is a directory.
type DiskPlace struct{ Root string }

func (p DiskPlace) Take(_ context.Context, sessions int, _ *Turn) (int, func(), error) {
	return sessions, func() {}, nil
}

func (p DiskPlace) Into(r *xfer.Receiving, top, folder string, _ PlaceNote, in *Landed) {
	r.Dir = filepath.Join(p.Root, top, folder)
	if top == "" {
		r.Dir = p.Root
	}
	in.Dir = r.Dir
}

func (p DiskPlace) Held(name string, parts map[string]bool) (n int64, err error) {
	top := filepath.Join(p.Root, name)
	err = filepath.WalkDir(top, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) { // none yet, or the owner takes files out now
				return nil
			}
			return err
		}
		if e.IsDir() && filepath.Dir(p) == top && parts[e.Name()] {
			return fs.SkipDir
		}
		if p == top {
			return nil
		}
		fi, err := e.Info()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if e.IsDir() {
			n += Block
		} else {
			n += OnDisk(fi.Size())
		}
		return nil
	})
	return n, err
}

// Placed: something is there, and no part of a transfer.
func (p DiskPlace) Placed(top, folder string) bool {
	es, err := os.ReadDir(filepath.Join(p.Root, top, folder))
	return err == nil && len(es) > 0 && !slices.ContainsFunc(es, func(e fs.DirEntry) bool { return strings.HasPrefix(e.Name(), xfer.StagePrefix) })
}

func (p DiskPlace) Drop(top, folder string) error {
	dir := filepath.Join(p.Root, top, folder)
	es, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range es {
		if strings.HasPrefix(e.Name(), xfer.StagePrefix) {
			err = errors.Join(err, os.RemoveAll(filepath.Join(dir, e.Name())))
		}
	}
	_ = os.Remove(dir) // only when nothing is in it
	return err
}
