// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

// reader is a Receiving.Verified that reads each range as it is told: the
// sender's bytes, each told once.
type reader struct {
	t    *testing.T
	want map[int][]byte
	mu   sync.Mutex
	told map[int][][2]int64
}

func (r *reader) verified(i int, file string, from, to int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if from < 0 || to <= from || to > int64(len(r.want[i])) {
		r.t.Errorf("entry %d of %d bytes: told %d to %d", i, len(r.want[i]), from, to)
		return
	}
	f, err := os.Open(file) // #nosec G304 -- the receive's own stage
	if err != nil {
		r.t.Error(err)
		return
	}
	defer f.Close() //nolint:errcheck
	b := make([]byte, to-from)
	if _, err := io.ReadFull(io.NewSectionReader(f, from, to-from), b); err != nil || !bytes.Equal(b, r.want[i][from:to]) {
		r.t.Errorf("entry %d: %d to %d read as told (%v) are not the sender's", i, from, to, err)
	}
	r.told[i] = append(r.told[i], [2]int64{from, to})
}

// reads is a reader of s's entries, the files of src.
func reads(t *testing.T, s *Source, src string) *reader {
	t.Helper()
	r := &reader{t: t, want: map[int][]byte{}, told: map[int][][2]int64{}}
	for i, e := range s.Manifest.Entries {
		if !e.Dir {
			b, err := os.ReadFile(filepath.Join(filepath.Dir(src), e.Path)) // #nosec G304 -- the test's own
			must(t, err)
			r.want[i] = b
		}
	}
	return r
}

// whole: every byte of every file was told, once.
func (r *reader) whole() {
	r.t.Helper()
	for i, b := range r.want {
		told := slices.Clone(r.told[i])
		slices.SortFunc(told, func(a, b [2]int64) int { return int(a[0] - b[0]) })
		at := int64(0)
		for _, x := range told {
			if x[0] != at {
				r.t.Fatalf("entry %d: %d to %d told next to %d: a gap, or bytes told twice", i, x[0], x[1], at)
			}
			at = x[1]
		}
		if at != int64(len(b)) {
			r.t.Errorf("entry %d: told up to %d of %d", i, at, len(b))
		}
	}
}

// heldFrom holds a session's writes past the first n bytes until open closes.
type heldFrom struct {
	net.Conn
	n    int
	open <-chan struct{}
}

func (g *heldFrom) Write(p []byte) (int, error) {
	if g.n -= len(p); g.n < 0 {
		<-g.open
	}
	return g.Conn.Write(p)
}

// Eight sessions write a file's chunks out of order: each is told once it
// can be read, as the sender's bytes, and every byte is told once. The
// session with the first chunk is held until the others wrote ten, so the
// order is never the file's.
func TestVerifiedTellsEachRangeOnceItIsWritten(t *testing.T) {
	t.Parallel()
	src := tree(t, 64*maxData+7)
	s, err := NewSource([]string{src})
	must(t, err)
	r, open := reads(t, s, src), make(chan struct{})
	var once sync.Once
	x := &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter {
		if n == 1 {
			return &heldFrom{Conn: c, n: 64 << 10, open: open}
		}
		return c
	}}
	first, _ := x.open(t.Context())
	a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: t.TempDir(), K: 8, Open: x.open, run: 1, tail: 1 << 40, Verified: r.verified,
		File: func(_ int, done, size int64) {
			if done >= 10*maxData && size > maxData {
				once.Do(func() { close(open) })
			}
		}})
	x.wg.Wait()
	if err != nil || !a.OK {
		t.Fatalf("receive %+v, %v", a, err)
	}
	for i, b := range r.want {
		if len(b) > maxData && r.told[i][0][0] == 0 {
			t.Error("the first chunk was told first: nothing came out of order")
		}
	}
	r.whole()
}

// A resume tells what the stage held first, then the rest.
func TestVerifiedStartsAtWhatTheStageHeld(t *testing.T) {
	t.Parallel()
	src := tree(t, 30*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	x := &striped{t: t, s: s, wrap: func(_ int, c net.Conn) io.ReadWriter { return &cutConn{c, 12 * maxData} }}
	first, _ := x.open(t.Context())
	if _, err = ReceiveFrom(context.Background(), first, Receiving{Dir: dst}); err == nil {
		t.Fatal("the cut receive committed")
	}
	x.wg.Wait()
	r := reads(t, s, src)
	y := &striped{t: t, s: s}
	first, _ = y.open(t.Context()) // one session, as the first receive: a trace has one form
	var held, toldFirst int64
	a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, Verified: r.verified,
		Start: func(_, h int64) { held = h }, File: func(int, int64, int64) {
			if toldFirst == 0 {
				for _, told := range r.told {
					for _, x := range told {
						toldFirst += x[1] - x[0]
					}
				}
			}
		}})
	y.wg.Wait()
	if err != nil || !a.OK {
		t.Fatalf("resumed receive %+v, %v", a, err)
	}
	if held < 5*maxData || toldFirst < held {
		t.Fatalf("the stage held %d, told by the first new chunk: %d", held, toldFirst)
	}
	r.whole()
}

// cutConn fails a sender's writes once n bytes went.
type cutConn struct {
	net.Conn
	n int
}

func (c *cutConn) Write(p []byte) (int, error) {
	if c.n -= len(p); c.n < 0 {
		_ = c.Conn.Close()
	}
	return c.Conn.Write(p)
}

// A file the sender sends from its start again is told so (0, 0) before
// its bytes go.
func TestVerifiedVoidsAFileThatStartsAgain(t *testing.T) {
	t.Parallel()
	s, err := NewSource([]string{tree(t, 3*maxData)})
	must(t, err)
	a, b := net.Pipe()
	go func() { _, _, _ = s.ServeWith(a, Serving{}) }()
	frames, sum, err := manifest(newConn(b), maxManifest)
	must(t, err)
	_ = b.Close()
	r, err := newReceiver(t.TempDir(), s.Manifest, frames, sum)
	must(t, err)
	defer r.close()
	big := slices.IndexFunc(s.Manifest.Entries, func(e Entry) bool { return e.Size == 3*maxData })
	var told [][2]int64
	r.verified = func(_ int, file string, from, to int64) {
		if fi, err := os.Stat(file); err != nil || fi.Size() < to || fi.Size() == 0 {
			t.Errorf("told %d to %d with the file at %v, %v", from, to, fi, err)
		}
		told = append(told, [2]int64{from, to})
	}
	write := func(kept bool, cs ...int64) {
		f, err := r.openFile(big, kept)
		must(t, err)
		defer f.Close() //nolint:errcheck
		for _, c := range cs {
			_, err = f.WriteAt(make([]byte, maxData), c*maxData)
			must(t, err)
			must(t, r.wroteChunk(big, c, f))
		}
	}
	write(false, 1, 0) // new: nothing to void
	write(false, 0)
	if want := [][2]int64{{maxData, 2 * maxData}, {0, maxData}, {0, 0}, {0, maxData}}; !slices.Equal(told, want) {
		t.Fatalf("told %v, want %v", told, want)
	}
}
