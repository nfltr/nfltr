// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfertest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/nfltr/nfltr/send/xfer"
)

// Objects is an in-memory xfer.Objects.
type Objects struct {
	// Hook, when set, runs before each request with its name (Begin, Part,
	// Complete, Abort, Uploads, Empty, Stat). refuse: it has no effect and
	// ends with this error. lose: it has its effect, and the answer is lost:
	// it ends with this error.
	Hook func(ctx context.Context, request, object string) (refuse, lose error)

	mu    sync.Mutex
	next  int
	files map[string][]byte
	ups   map[string]*upload
	seen  []string // every object ever made, in order
}

type upload struct {
	name  string
	parts map[int][]byte
}

// request runs f as the request what for name.
func (o *Objects) request(ctx context.Context, what, name string, f func() error) error {
	var refuse, lose error
	if o.Hook != nil {
		refuse, lose = o.Hook(ctx, what, name)
	}
	if refuse == nil {
		refuse = ctx.Err()
	}
	if refuse != nil {
		return refuse
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.files == nil {
		o.files, o.ups = map[string][]byte{}, map[string]*upload{}
	}
	if err := f(); err != nil {
		return err
	}
	return lose
}

func (o *Objects) Begin(ctx context.Context, name string) (id string, err error) {
	return id, o.request(ctx, "Begin", name, func() error {
		o.next++
		id = fmt.Sprintf("u%d", o.next)
		o.ups[id] = &upload{name, map[int][]byte{}}
		return nil
	})
}

func (o *Objects) Part(ctx context.Context, name, id string, n int, body io.ReadSeeker, size int64, sum [32]byte) (string, error) {
	return tag(sum[:]), o.request(ctx, "Part", name, func() error {
		u := o.ups[id]
		if u == nil || u.name != name {
			return xfer.ErrNoUpload
		}
		if _, err := body.Seek(0, io.SeekStart); err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(body, size))
		if err != nil {
			return err
		}
		if sha256.Sum256(b) != sum || int64(len(b)) != size {
			return errors.New("xfertest: not the bytes of the sum")
		}
		u.parts[n] = b
		return nil
	})
}

// Tag is Stat's tag of an object of these bytes.
func Tag(b []byte) string { sum := sha256.Sum256(b); return tag(sum[:]) }

func tag(sum []byte) string { return fmt.Sprintf("%x", sum[:8]) }

func (o *Objects) Complete(ctx context.Context, name, id string, tags []string) error {
	return o.request(ctx, "Complete", name, func() error {
		u := o.ups[id]
		if u == nil || u.name != name {
			return xfer.ErrNoUpload
		}
		var all []byte
		for i, t := range tags {
			sum := sha256.Sum256(u.parts[i+1])
			if u.parts[i+1] == nil || tag(sum[:]) != t {
				return fmt.Errorf("xfertest: part %d of %q is not the one named", i+1, name)
			}
			all = append(all, u.parts[i+1]...)
		}
		delete(o.ups, id)
		o.files[name] = all
		o.seen = append(o.seen, name)
		return nil
	})
}

func (o *Objects) Abort(ctx context.Context, name, id string) error {
	return o.request(ctx, "Abort", name, func() error { delete(o.ups, id); return nil })
}

func (o *Objects) Uploads(ctx context.Context, name string) (ids []string, err error) {
	return ids, o.request(ctx, "Uploads", name, func() error {
		for id, u := range o.ups {
			if u.name == name {
				ids = append(ids, id)
			}
		}
		return nil
	})
}

func (o *Objects) Empty(ctx context.Context, name string) error {
	return o.request(ctx, "Empty", name, func() error {
		o.files[name] = []byte{}
		o.seen = append(o.seen, name)
		return nil
	})
}

func (o *Objects) Stat(ctx context.Context, name string) (size int64, etag string, err error) {
	return size, etag, o.request(ctx, "Stat", name, func() error {
		b, ok := o.files[name]
		if !ok {
			return fs.ErrNotExist
		}
		sum := sha256.Sum256(b)
		size, etag = int64(len(b)), tag(sum[:])
		return nil
	})
}

// Files are the objects and their bytes.
func (o *Objects) Files() map[string][]byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return maps.Clone(o.files)
}

// Under is the number of uploads under way.
func (o *Objects) Under() int { o.mu.Lock(); defer o.mu.Unlock(); return len(o.ups) }

// Drop forgets every upload under way, as a store does after a time.
func (o *Objects) Drop() { o.mu.Lock(); defer o.mu.Unlock(); clear(o.ups) }

// Remove removes every object, as their owner does.
func (o *Objects) Remove() { o.mu.Lock(); defer o.mu.Unlock(); clear(o.files) }

// Damage changes a byte of each object whose name ends in suffix.
func (o *Objects) Damage(suffix string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, name := range slices.Collect(maps.Keys(o.files)) {
		if strings.HasSuffix(name, suffix) {
			b := bytes.Clone(o.files[name])
			b[0] ^= 1
			o.files[name] = b
		}
	}
}
