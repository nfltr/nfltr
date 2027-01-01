// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package atomicfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestWriteReplacesAndSetsMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Write(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("two"), 0o640); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "two" {
		t.Fatalf("got %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o640 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
}

func TestWriteMissingDirLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	if err := Write(filepath.Join(dir, "no", "such", "f"), []byte("x"), 0o600); err == nil {
		t.Fatal("want error")
	}
	assertOnly(t, dir)
}

func TestWriteRenameFailureRemovesTemp(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "child"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(target, []byte("x"), 0o600); err == nil {
		t.Fatal("want error renaming over a non-empty directory")
	}
	assertOnly(t, dir, "target")
}

func TestWriteConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	const writers, rounds = 8, 50
	payloads := make([][]byte, writers)
	for i := range payloads {
		payloads[i] = bytes.Repeat([]byte{byte('a' + i)}, 64<<10)
	}
	var wg sync.WaitGroup
	errs := make(chan error, writers*rounds)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				if err := Write(path, payloads[i], 0o600); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	// A reader must only ever see one writer's complete payload.
	stop := make(chan struct{})
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			got, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			if len(got) != len(payloads[0]) || len(bytes.Trim(got, string(got[:1]))) != 0 {
				errs <- os.ErrInvalid
				return
			}
		}
	}()
	wg.Wait()
	close(stop)
	<-readDone
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write: %v", err)
	}
	assertOnly(t, dir, "state.json")
}

func assertOnly(t *testing.T, dir string, want ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != len(want) {
		t.Fatalf("dir has %d entries, want %v", len(ents), want)
	}
	for i, e := range ents {
		if e.Name() != want[i] {
			t.Fatalf("unexpected entry %q, want %v", e.Name(), want)
		}
	}
}

func TestWriteIsDurableBeforeReturn(t *testing.T) {
	var order []string
	oldS, oldR, oldD := syncFile, rename, syncDir
	t.Cleanup(func() { syncFile, rename, syncDir = oldS, oldR, oldD })
	syncFile = func(f *os.File) error { order = append(order, "sync"); return oldS(f) }
	rename = func(a, b string) error { order = append(order, "rename"); return oldR(a, b) }
	syncDir = func(d string) error { order = append(order, "syncdir"); return oldD(d) }
	if err := Write(filepath.Join(t.TempDir(), "s"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(order); got != "[sync rename syncdir]" {
		t.Fatalf("order %s, want [sync rename syncdir]", got)
	}
}

func TestWriteSyncFailureKeepsOldContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s")
	if err := Write(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldS := syncFile
	t.Cleanup(func() { syncFile = oldS })
	syncFile = func(*os.File) error { return errors.New("eio") }
	if err := Write(path, []byte("new"), 0o600); err == nil {
		t.Fatal("want error")
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("got %q", got)
	}
	assertOnly(t, dir, "s")
}

func BenchmarkWrite(b *testing.B) {
	path := filepath.Join(b.TempDir(), "state.json")
	data := bytes.Repeat([]byte("x"), 64<<10)
	for b.Loop() {
		if err := Write(path, data, 0o600); err != nil {
			b.Fatal(err)
		}
	}
}

// TestWriteDirSyncFailureIsErrDirNotSynced: a failure after the rename
// says the new content is in place.
func TestWriteDirSyncFailureIsErrDirNotSynced(t *testing.T) {
	old := syncDir
	t.Cleanup(func() { syncDir = old })
	syncDir = func(string) error { return errors.New("input/output error") }
	path := filepath.Join(t.TempDir(), "state.json")
	if err := Write(path, []byte("new"), 0o600); !errors.Is(err, ErrDirNotSynced) {
		t.Fatalf("Write = %v, want ErrDirNotSynced", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("file = %q", got)
	}
}

// A file WriteNew is still making is absent, never empty or half written:
// nodes of one machine making the machine key together read it in between
// and one advertised no machine label while it answered under the machine
// key. A second maker keeps the first.
func TestWriteNewNeverShowsAPartialFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "machine.key")
	seen := false
	link = func(old, new string) error {
		seen = true
		if _, err := os.Stat(path); err == nil {
			t.Error("the file is visible before it is whole")
		}
		if b, _ := os.ReadFile(old); string(b) != "whole key\n" {
			t.Errorf("linked %q, want the whole content", b)
		}
		return os.Link(old, new)
	}
	t.Cleanup(func() { link = os.Link })
	if err := WriteNew(path, []byte("whole key\n"), 0o600); err != nil || !seen {
		t.Fatalf("WriteNew: %v (linked: %v)", err, seen)
	}
	link = os.Link
	if err := WriteNew(path, []byte("other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "whole key\n" {
		t.Fatalf("a second WriteNew replaced the file: %q", b)
	}
	if info, err := os.Stat(path); err == nil && runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", info.Mode().Perm())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("left %d files, want the file alone", len(ents))
	}
}

// WriteFrom streams into the temp file and is durable in the same order as
// Write: a crash before the rename leaves the old file, after the directory
// sync the new one (nfltr update swaps its own binary this way).
func TestWriteFromIsDurableBeforeReturn(t *testing.T) {
	var order []string
	oldS, oldR, oldD := syncFile, rename, syncDir
	t.Cleanup(func() { syncFile, rename, syncDir = oldS, oldR, oldD })
	syncFile = func(f *os.File) error { order = append(order, "sync"); return oldS(f) }
	rename = func(a, b string) error { order = append(order, "rename"); return oldR(a, b) }
	syncDir = func(d string) error { order = append(order, "syncdir"); return oldD(d) }
	path := filepath.Join(t.TempDir(), "s")
	err := WriteFrom(path, 0o755, func(w io.Writer) error {
		order = append(order, "fill")
		_, err := w.Write([]byte("new"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(order); got != "[fill sync rename syncdir]" {
		t.Fatalf("order %s, want [fill sync rename syncdir]", got)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Fatalf("got %q", got)
	}
}

// A fill error (a failed download, a checksum mismatch) keeps the old file
// and leaves no temp file.
func TestWriteFromFillErrorKeepsOldContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s")
	if err := Write(path, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	bad := errors.New("checksum mismatch")
	err := WriteFrom(path, 0o755, func(w io.Writer) error {
		_, _ = w.Write([]byte("half"))
		return bad
	})
	if !errors.Is(err, bad) {
		t.Fatalf("WriteFrom = %v, want %v", err, bad)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("got %q", got)
	}
	assertOnly(t, dir, "s")
}

// Rename moves a file or directory and fsyncs the directory it left and
// the one it entered (once when they are one), so a machine crash after
// Rename returns never undoes or reorders the move
// (the org directory swaps of replace and join). A failed directory sync is
// ErrDirNotSynced: the move is done.
func TestRenameSyncsBothDirectories(t *testing.T) {
	var order []string
	oldR, oldD := rename, syncDir
	t.Cleanup(func() { rename, syncDir = oldR, oldD })
	rename = func(a, b string) error { order = append(order, "rename"); return oldR(a, b) }
	syncDir = func(d string) error { order = append(order, "syncdir "+filepath.Base(d)); return oldD(d) }
	root := t.TempDir()
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "a", "org"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Rename(filepath.Join(root, "a", "org"), filepath.Join(root, "b", "org")); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(order); got != "[rename syncdir b syncdir a]" {
		t.Fatalf("order %s, want [rename syncdir b syncdir a]", got)
	}
	order = nil
	if err := Rename(filepath.Join(root, "b", "org"), filepath.Join(root, "b", "org2")); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(order); got != "[rename syncdir b]" {
		t.Fatalf("same directory: order %s, want [rename syncdir b]", got)
	}
	syncDir = func(string) error { return errors.New("EIO") }
	if err := Rename(filepath.Join(root, "b", "org2"), filepath.Join(root, "a", "org")); !errors.Is(err, ErrDirNotSynced) {
		t.Fatalf("sync failure: %v, want ErrDirNotSynced", err)
	}
	if _, err := os.Stat(filepath.Join(root, "a", "org")); err != nil {
		t.Fatalf("the move is done even when the sync fails: %v", err)
	}
}
