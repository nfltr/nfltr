// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package dirwatch

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func watch(t *testing.T, w *Watcher, err error) {
	t.Helper()
	must(t, err)
	t.Cleanup(w.Close)
}

// told waits for want; go test's -timeout is the only bound.
func told(t *testing.T, w *Watcher, want string) {
	t.Helper()
	for {
		select {
		case p, ok := <-w.Events:
			if !ok {
				t.Fatal("the watch ended")
			}
			if p == want {
				return
			}
		case err := <-w.Errors:
			t.Fatal(err)
		}
	}
}

// quiet drains the events of what was done before, until none comes for 200 ms.
func quiet(w *Watcher) {
	for {
		select {
		case <-w.Events:
		case <-time.After(200 * time.Millisecond): //realclock: the kernel's events have no bubble
			return
		}
	}
}

func appendTo(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	must(t, err)
	_, err = f.WriteString("x\n")
	must(t, err)
	must(t, f.Close())
}

// TestFileIsToldOfEveryChange: created, appended in place, replaced, and
// appended in place again (the new file, not the one that was replaced),
// removed; a file beside it is not told.
func TestFileIsToldOfEveryChange(t *testing.T) {
	t.Parallel()
	//realclock: the kernel's events have no bubble
	dir := t.TempDir()
	path, beside := filepath.Join(dir, "f"), filepath.Join(dir, "beside")
	w, err := Files(path)
	watch(t, w, err)
	for _, step := range []struct {
		name string
		do   func()
	}{
		{"create", func() { must(t, os.WriteFile(path, nil, 0o600)) }},
		{"append", func() { appendTo(t, path) }},
		{"replace", func() { must(t, os.WriteFile(beside, nil, 0o600)); must(t, os.Rename(beside, path)) }},
		{"append to the new file", func() { appendTo(t, path) }},
		{"remove", func() { must(t, os.Remove(path)) }},
		{"create again", func() { must(t, os.WriteFile(path, nil, 0o600)) }},
	} {
		t.Log(step.name)
		step.do()
		told(t, w, path)
		quiet(w)
	}
	must(t, os.WriteFile(beside, []byte("x"), 0o600))
	select {
	case p := <-w.Events:
		t.Fatalf("told of %s for a file beside it", p)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestDirectoryIsToldOfARename: what a renewal or a revocation is.
func TestDirectoryIsToldOfARename(t *testing.T) {
	t.Parallel()
	//realclock: the kernel's events have no bubble
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	must(t, os.WriteFile(path, nil, 0o600))
	must(t, os.WriteFile(path+".new", nil, 0o600))
	w, err := New(dir)
	watch(t, w, err)
	quiet(w)
	must(t, os.Rename(path+".new", path))
	told(t, w, dir)
}

// TestConfigMapSwapIsTold: Kubernetes renames a new ..data link over the
// old one; the file's own link stays.
func TestConfigMapSwapIsTold(t *testing.T) {
	t.Parallel()
	//realclock: the kernel's events have no bubble
	dir := t.TempDir()
	for _, v := range []string{"..1", "..2"} {
		must(t, os.Mkdir(filepath.Join(dir, v), 0o700))
		must(t, os.WriteFile(filepath.Join(dir, v, "f"), []byte(v), 0o600))
	}
	data, path := filepath.Join(dir, "..data"), filepath.Join(dir, "f")
	must(t, os.Symlink("..1", data))
	must(t, os.Symlink("..data/f", path))
	w, err := Files(path)
	watch(t, w, err)
	quiet(w)
	must(t, os.Symlink("..2", data+"_tmp"))
	must(t, os.Rename(data+"_tmp", data))
	told(t, w, path)
}

// TestMissingDirectoryIsAnError: the caller polls then; a watch of nothing
// would keep it from that.
func TestMissingDirectoryIsAnError(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "none")
	if _, err := New(dir); err == nil {
		t.Error("a watch of a missing directory")
	}
	if _, err := Files(filepath.Join(dir, "f")); err == nil {
		t.Error("a watch of a file in a missing directory")
	}
}
