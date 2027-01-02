// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfertest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io/fs"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded test payload, not a secret
	"testing"

	"github.com/nfltr/nfltr/send/xfer"
)

// ObjectsContract is what a receive relies on in every xfer.Objects (spec
// InboxStore.tla, the requests): run on the one of tests and on real ones.
// name is a folder nobody uses; read reads an object whole; parts, but the
// last, are of partSize.
func ObjectsContract(t *testing.T, o xfer.Objects, name string, partSize int, read func(name string) ([]byte, error)) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	rnd := rand.NewChaCha8([32]byte{2})
	bytesOf := func(n int) []byte { p := make([]byte, n); _, _ = rnd.Read(p); return p }
	one, two, other := bytesOf(partSize), bytesOf(partSize/3+1), bytesOf(partSize)
	part := func(name, up string, n int, p []byte) (string, error) {
		return o.Part(ctx, name, up, n, bytes.NewReader(p), int64(len(p)), sha256.Sum256(p))
	}
	for _, name := range []string{name + "/plain", name + "/a ü+%&=?#'(1)*~.txt", name + "/🦊/nested"} {
		if _, _, err := o.Stat(ctx, name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%q: a Stat of what is not there: %v", name, err)
		}
		up, err := o.Begin(ctx, name)
		must(err)
		if ups, err := o.Uploads(ctx, name); err != nil || len(ups) != 1 || ups[0] != up {
			t.Fatalf("%q: uploads %q, %v: want %q", name, ups, err, up)
		}
		// Parts in any order; the same number again replaces it.
		t2, err := part(name, up, 2, two)
		must(err)
		_, err = part(name, up, 1, other)
		must(err)
		t1, err := part(name, up, 1, one)
		must(err)
		if _, err := o.Part(ctx, name, up, 3, bytes.NewReader(one), int64(len(one)), sha256.Sum256(other)); err == nil {
			t.Fatalf("%q: a part of other bytes than its sum was taken", name)
		}
		if _, _, err := o.Stat(ctx, name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%q shows before it is complete: %v", name, err)
		}
		must(o.Complete(ctx, name, up, []string{t1, t2}))
		size, tag, err := o.Stat(ctx, name)
		if err != nil || size != int64(len(one)+len(two)) || tag == "" {
			t.Fatalf("%q: %d bytes, tag %q, %v", name, size, tag, err)
		}
		if got, err := read(name); err != nil || !bytes.Equal(got, append(bytes.Clone(one), two...)) {
			t.Fatalf("%q reads back as %d other bytes, %v", name, len(got), err)
		}
		if ups, err := o.Uploads(ctx, name); err != nil || len(ups) != 0 {
			t.Fatalf("%q: uploads %q after it was completed, %v", name, ups, err)
		}
		if _, err := part(name, up, 1, one); !errors.Is(err, xfer.ErrNoUpload) {
			t.Fatalf("%q: a part of an upload that ended: %v", name, err)
		}
		// Again: unknown, or (some stores keep it a while) the same object.
		if err := o.Complete(ctx, name, up, []string{t1, t2}); err != nil && !errors.Is(err, xfer.ErrNoUpload) {
			t.Fatalf("%q: completed again: %v", name, err)
		}
	}
	gone := name + "/aborted"
	up, err := o.Begin(ctx, gone)
	must(err)
	tag, err := part(gone, up, 1, one)
	must(err)
	must(o.Abort(ctx, gone, up))
	must(o.Abort(ctx, gone, up))
	if err := o.Complete(ctx, gone, up, []string{tag}); !errors.Is(err, xfer.ErrNoUpload) {
		t.Fatalf("an aborted upload was completed: %v", err)
	}
	if ups, err := o.Uploads(ctx, gone); err != nil || len(ups) != 0 {
		t.Fatalf("uploads %q after an abort, %v", ups, err)
	}
	must(o.Empty(ctx, name+"/empty"))
	if size, _, err := o.Stat(ctx, name+"/empty"); err != nil || size != 0 {
		t.Fatalf("an empty object: %d bytes, %v", size, err)
	}
}
