// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// memFile is a File that is not a path (as an Android content:// URI read
// through its descriptor): its bytes in memory, its mtime unknown.
type memFile struct {
	id    string
	b     []byte
	mtime int64 // 0: not known
	opens int
}

func (m *memFile) ID() string                           { return m.id }
func (m *memFile) Stat() (size, mtime int64, err error) { return int64(len(m.b)), m.mtime, nil }
func (m *memFile) Open() (FileReader, error) {
	m.opens++
	return nopCloser{bytes.NewReader(m.b)}, nil
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }

// Files that are not paths are sent as paths are: the receiver gets each
// under its item's name, the directories its names hold made.
func TestNewSourceFilesSendsWhatIsNotAPath(t *testing.T) {
	t.Parallel()
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB: several chunks
	s, err := NewSourceFiles([]Item{
		{Path: "album", Mode: 0o755},
		{Path: "album/a.jpg", Mode: 0o644, File: &memFile{id: "content://media/1", b: big}},
		{Path: "b.txt", File: &memFile{id: "content://media/2", b: []byte("hello")}},
	}, "")
	must(t, err)
	dst := t.TempDir()
	sr, rr := session(t, s, dst, 0)
	if sr.err != nil || rr.err != nil || !rr.a.OK {
		t.Fatalf("sender %+v, receiver %+v", sr, rr)
	}
	for name, want := range map[string][]byte{"album/a.jpg": big, "b.txt": []byte("hello")} {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		must(t, err)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: got %d bytes, want %d", name, len(got), len(want))
		}
	}
}

// A name a receiver would refuse, or one offered twice, is refused before
// anything is served.
func TestNewSourceFilesRefusesBadNames(t *testing.T) {
	t.Parallel()
	f := &memFile{id: "content://media/1", b: []byte("x")}
	for _, items := range [][]Item{
		{{Path: "../x", File: f}},
		{{Path: "/abs", File: f}},
		{{Path: "a/./b", File: f}},
		{{Path: "", File: f}},
		{{Path: "x", File: f}, {Path: "x", File: f}},
	} {
		if _, err := NewSourceFiles(items, ""); err == nil {
			t.Errorf("%+v: taken", items)
		}
	}
}

// A File whose size changed since it was offered is refused (ErrChanged),
// nothing committed.
func TestNewSourceFilesRefusesAChangedFile(t *testing.T) {
	t.Parallel()
	f := &memFile{id: "content://media/1", b: []byte("hello")}
	s, err := NewSourceFiles([]Item{{Path: "f", File: f}}, "")
	must(t, err)
	f.b = []byte("hello, changed")
	dst := t.TempDir()
	sr, rr := session(t, s, dst, 0)
	if !errors.Is(sr.err, ErrChanged) || rr.a.OK {
		t.Fatalf("sender %+v, receiver %+v: want ErrChanged and nothing committed", sr, rr)
	}
}

// A file unchanged since a run that hashed it (its ID, size and mtime) is
// not read again; one whose size or mtime changed, or whose mtime is not
// known, is; an unreadable cache is an empty one. The trees are the same.
func TestNewSourceFilesCachesTrees(t *testing.T) {
	t.Parallel()
	cache := filepath.Join(t.TempDir(), "trees")
	big := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	f := &memFile{id: "content://media/1", b: big, mtime: 1}
	nomtime := &memFile{id: "content://media/2", b: []byte("x")}
	items := []Item{{Path: "a", File: f}, {Path: "b", File: nomtime}}
	src := func() *Source {
		t.Helper()
		s, err := NewSourceFiles(items, cache)
		must(t, err)
		return s
	}
	first := src()
	if s := src(); f.opens != 1 || nomtime.opens != 2 || s.Manifest.Entries[0].BLAKE3 != first.Manifest.Entries[0].BLAKE3 {
		t.Fatalf("opens %d, %d (want 1, 2); roots %s, %s", f.opens, nomtime.opens, s.Manifest.Entries[0].BLAKE3, first.Manifest.Entries[0].BLAKE3)
	}
	f.mtime = 2 // touched
	src()
	if f.opens != 2 {
		t.Fatalf("a touched file was not hashed again (opens %d)", f.opens)
	}
	f.b = append([]byte("changed"), big[7:]...)
	f.b = append(f.b, '!') // its size changed, its mtime not
	s := src()
	if f.opens != 3 {
		t.Fatalf("a changed file was not hashed again (opens %d)", f.opens)
	}
	dst := t.TempDir()
	if sr, rr := session(t, s, dst, 0); sr.err != nil || !rr.a.OK {
		t.Fatalf("sender %+v, receiver %+v", sr, rr)
	}
	if got, _ := os.ReadFile(filepath.Join(dst, "a")); !bytes.Equal(got, f.b) {
		t.Fatal("the changed file was not received as it is now")
	}
	must(t, os.WriteFile(filepath.Join(cache, cacheName), []byte("not a cache"), 0o600))
	n := f.opens // the session opened it too
	src()
	if f.opens != n+1 {
		t.Fatalf("an unreadable cache was trusted (opens %d)", f.opens)
	}
}

// A file on disk is cached by its path: one written again (its mtime
// changed) is hashed again; the cache is keyed by mtime, so the same
// bytes changed under an unchanged mtime are not seen until sent (the
// receiver refuses them: ErrUnverified).
func TestNewSourceFilesCachesPaths(t *testing.T) {
	t.Parallel()
	cache := t.TempDir()
	p := filepath.Join(t.TempDir(), "f")
	root := func() string {
		t.Helper()
		s, err := NewSourceFiles([]Item{{Path: "f", File: PathFile(p)}}, cache)
		must(t, err)
		return s.Manifest.Entries[0].BLAKE3
	}
	must(t, os.WriteFile(p, []byte("one"), 0o600))
	old := time.Unix(1_700_000_000, 0)
	must(t, os.Chtimes(p, old, old))
	first := root()
	must(t, os.WriteFile(p, []byte("two"), 0o600))
	must(t, os.Chtimes(p, old, old))
	if root() != first {
		t.Fatal("an unchanged size and mtime was hashed again: no cache")
	}
	now := old.Add(time.Second)
	must(t, os.Chtimes(p, now, now))
	if root() == first {
		t.Fatal("a file whose mtime changed was not hashed again")
	}
}

// A name that is not UTF-8 is refused by the sender before it reads a
// file; a manifest whose name decodes to another (the escape an encoder
// marks a loss with, half a surrogate pair, bytes that are not UTF-8) by
// the receiver; nothing lands. A name that has U+FFFD itself arrives.
func TestNameNotUTF8IsRefusedAtBothEnds(t *testing.T) {
	t.Parallel()
	f := &memFile{id: "content://media/1", b: []byte("x")}
	_, err := NewSourceFiles([]Item{{Path: "d", Mode: 0o755}, {Path: "a", File: f}, {Path: "d/caf\xe9.txt", File: f}}, "")
	if err == nil || !strings.Contains(err.Error(), `"d/caf\xe9.txt"`) || !strings.Contains(err.Error(), "rename it") || f.opens != 0 {
		t.Fatalf("sender: %v, %d files read: want the file named, the fix, and nothing read", err, f.opens)
	}

	for name, m := range map[string][]byte{
		"the escape":           []byte(`{"version":8,"entries":[{"path":"a\ufffd","dir":true,"mode":493}]}`),
		"half a pair":          []byte(`{"version":8,"entries":[{"path":"a\ud800","dir":true,"mode":493}]}`),
		"bytes":                []byte("{\"version\":8,\"entries\":[{\"path\":\"a\xe9\",\"dir\":true,\"mode\":493}]}"),
		"beside a real U+FFFD": []byte("{\"version\":8,\"entries\":[{\"path\":\"a\uFFFD\",\"dir\":true},{\"path\":\"b\\ufffd\",\"dir\":true}]}"),
	} {
		dst := t.TempDir()
		a, err := Receive(struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(frame(frameManifest, m)), io.Discard}, dst, nil)
		if !errors.Is(err, ErrRefused) || !strings.Contains(a.Message, "ask the sender to rename it") || len(names(t, dst)) != 0 {
			t.Errorf("%s: %+v, %v, %q in the directory: want it refused, the fix named, nothing there", name, a, err, names(t, dst))
		}
	}

	s, err := NewSourceFiles([]Item{{Path: "a\uFFFD", File: f}}, "")
	must(t, err)
	dst := t.TempDir()
	if sr, rr := session(t, s, dst, 0); sr.err != nil || rr.err != nil || !rr.a.OK {
		t.Fatalf("sender %+v, receiver %+v", sr, rr)
	}
	if got := names(t, dst); len(got) != 1 || got[0] != "a\uFFFD" {
		t.Fatalf("the directory holds %q", got)
	}
}

// A file changed or deleted after it was offered ends the receive at once:
// the receiver learns which file and what to do, not where the sender
// keeps it; the sender that it was told. Nothing lands.
func TestChangedFileIsNamedAtTheReceiver(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(f string) error{
		"deleted":   os.Remove,
		"truncated": func(f string) error { return os.Truncate(f, 1) },
		"touched":   func(f string) error { return os.Chtimes(f, time.Unix(1, 0), time.Unix(1, 0)) },
	} {
		base := filepath.Join(t.TempDir(), "album")
		must(t, os.Mkdir(base, 0o755))
		f := filepath.Join(base, "a.jpg")
		must(t, os.WriteFile(f, []byte("a picture"), 0o644))
		s, err := NewSource([]string{base})
		must(t, err)
		must(t, change(f))
		dst := t.TempDir()
		sr, rr := session(t, s, dst, 0)
		if !errors.Is(sr.err, ErrChanged) || sr.a.Changed != "album/a.jpg" || !strings.HasPrefix(sr.err.Error(), "album/a.jpg "+ErrChanged.Error()) {
			t.Errorf("%s: sender %+v: want ErrChanged, the receiver told", name, sr)
		}
		if !errors.Is(rr.err, ErrRefused) || !errors.Is(rr.err, ErrChanged) || !strings.Contains(rr.err.Error(), `"album/a.jpg" changed`) || !strings.Contains(rr.err.Error(), "ask the sender to send it again") {
			t.Errorf("%s: receiver %v: want the file named and the next step", name, rr.err)
		}
		if strings.Contains(rr.err.Error(), base) {
			t.Errorf("%s: the receiver is told the sender's directory: %v", name, rr.err)
		}
		if _, err := os.Lstat(filepath.Join(dst, "album")); err == nil {
			t.Errorf("%s: landed", name)
		}
	}
}

// awayFile is a file whose store stops answering after left reads (below 0:
// it answers).
type awayFile struct {
	*memFile
	left atomic.Int32
}

func (f *awayFile) Open() (FileReader, error) {
	r, err := f.memFile.Open()
	return awayReader{r, f}, err
}

type awayReader struct {
	FileReader
	f *awayFile
}

func (r awayReader) ReadAt(p []byte, off int64) (int, error) {
	if r.f.left.Add(-1) == -1 {
		r.f.left.Store(0)
		return 0, fmt.Errorf("%w: the shelf at /srv/shelf is locked", ErrUnread)
	}
	return r.FileReader.ReadAt(p, off)
}

// A file that cannot be read now is no file that changed: the receiver is told
// to come again and not where the file is, keeps what it verified, and the
// same source sends the rest later.
func TestUnreadFileIsSentLater(t *testing.T) {
	t.Parallel()
	big := make([]byte, 16*maxData)
	_, _ = rand.Read(big)
	f := &awayFile{memFile: &memFile{id: "shelf", b: big}}
	f.left.Store(-1 << 20)
	s, err := NewSourceFiles([]Item{{Path: "f.bin", File: f}}, "")
	must(t, err)
	dst := t.TempDir()
	f.left.Store(8)
	sr, rr := session(t, s, dst, 0)
	if !errors.Is(sr.err, ErrUnread) || errors.Is(sr.err, ErrChanged) || sr.a.Refused != RefusedUnread || !strings.Contains(sr.err.Error(), "f.bin") {
		t.Fatalf("sender %+v", sr)
	}
	if !errors.Is(rr.err, ErrRefused) || errors.Is(rr.err, ErrChanged) || RefusedWord(rr.err) != RefusedUnread || !strings.Contains(rr.err.Error(), "try again later") || strings.Contains(rr.err.Error(), "shelf") {
		t.Fatalf("receiver %+v", rr)
	}
	if _, err := os.Lstat(filepath.Join(dst, "f.bin")); err == nil {
		t.Fatal("a part of it landed")
	}
	f.left.Store(-1 << 20)
	sr, rr = session(t, s, dst, 0)
	if sr.err != nil || rr.err != nil || !rr.a.OK || sr.sent > int64(len(big))*3/4 {
		t.Fatalf("again: sender %+v, receiver %+v, want the rest alone sent", sr, rr)
	}
	got, err := os.ReadFile(filepath.Join(dst, "f.bin"))
	if must(t, err); !bytes.Equal(got, big) {
		t.Fatal("another file landed")
	}
}

// goneFile is a file that is gone when it is opened to be sent.
type goneFile struct {
	*memFile
	left func()
}

func (g *goneFile) Open() (FileReader, error) {
	if g.left == nil {
		return g.memFile.Open()
	}
	g.left()
	return nil, os.ErrNotExist
}

// A sender whose receiver left before the word reports the change, not
// that the receiver was told: its caller serves the next session, which is.
func TestChangedFileNobodyWasToldOf(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		g := &goneFile{memFile: &memFile{id: "content://media/1", b: []byte("x")}}
		s, err := NewSourceFiles([]Item{{Path: "f", File: g}}, "")
		must(t, err)
		x, y := net.Pipe()
		g.left = func() { _ = y.Close(); synctest.Wait() } // the sender's reader saw the end
		go func() {
			c := newConn(y)
			_, _, _ = c.read(nil)
			_ = c.writeJSON(frameWant, want{Version: Version})
			_ = c.flush()
		}()
		a, _, err := s.Serve(x)
		_ = x.Close()
		if !errors.Is(err, ErrChanged) || a.Changed != "" {
			t.Fatalf("%+v, %v: want ErrChanged and nobody told", a, err)
		}
	})
}
