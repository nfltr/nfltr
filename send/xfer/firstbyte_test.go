// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/send/xfer/verified"
)

// treeNeed's prefix of the outboard verifies its chunk, the rest of the
// tree zeroed (what a version 7 receiver holds when the chunk comes); the
// first chunk needs only the left spine, and the need never shrinks.
func TestTreeNeedVerifiesItsChunk(t *testing.T) {
	t.Parallel()
	for _, size := range []int64{1, maxData, maxData + 1, 3 * maxData, 5*maxData + 7, 70*maxData + 3, 128 * maxData} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			data := make([]byte, size)
			_, _ = rand.Read(data)
			tr, err := verified.New(bytes.NewReader(data), size)
			must(t, err)
			depth := 0
			for n := chunks(size); n > 1; n = (n + 1) / 2 {
				depth++
			}
			if got := treeNeed(size, 0); got != 8+64*depth {
				t.Fatalf("chunk 0 needs %d bytes, want the left spine's %d", got, 8+64*depth)
			}
			prev := 0
			for k := range chunks(size) {
				need := treeNeed(size, k)
				if need < prev || need > len(tr.Outboard) {
					t.Fatalf("chunk %d needs %d bytes (previous %d, whole %d)", k, need, prev, len(tr.Outboard))
				}
				prev = need
				part := make([]byte, len(tr.Outboard))
				copy(part, tr.Outboard[:need])
				p := data[k*maxData : min((k+1)*maxData, size)]
				if !(verified.Tree{Root: tr.Root, Size: size, Outboard: part}).Chunk(p, k*maxData) {
					t.Fatalf("chunk %d does not verify with the tree's first %d bytes", k, need)
				}
			}
		})
	}
}

// A version 7 session sends a file's first chunk after only the tree's
// prefix that verifies treeAhead chunks, the rest of the tree with the
// data and after it; the whole tree comes before the file's end.
func TestTreeGoesWithTheData(t *testing.T) {
	t.Parallel()
	src := filepath.Join(t.TempDir(), "f")
	size := int64(70*maxData + 3)
	b := make([]byte, size)
	_, _ = rand.Read(b)
	must(t, os.WriteFile(src, b, 0o600))
	whole := verified.OutboardSize(size)
	for _, v := range []int{Version} {
		t.Run(fmt.Sprint("version ", v), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, err := NewSource([]string{src})
				must(t, err)
				a, bb := net.Pipe()
				defer a.Close() //nolint:errcheck
				type res struct{ before, atEnd int }
				done := make(chan res, 1)
				go func() {
					c := newConn(bb)
					_, _, _ = c.read(nil) // the manifest
					_ = c.writeJSON(frameWant, want{Version: v})
					_ = c.flush()
					var r res
					tree, data := 0, false
					for {
						ft, p, err := c.read(nil)
						if err != nil || ft == frameDone {
							break
						}
						switch ft {
						case frameTree:
							tree += len(p)
						case frameData:
							if !data {
								r.before, data = tree, true
							}
						case frameEnd:
							r.atEnd = tree
						}
					}
					_ = c.writeJSON(frameAnswer, Answer{OK: true})
					_ = c.flush()
					done <- r
				}()
				_ = a.SetDeadline(time.Now().Add(20 * time.Second))
				if _, _, err := s.Serve(a); err != nil {
					t.Fatal(err)
				}
				r := <-done
				want := treeNeed(size, treeAhead)
				if r.before != want || r.atEnd != whole {
					t.Fatalf("tree bytes before the first chunk %d (want %d), at the end %d (want %d)", r.before, want, r.atEnd, whole)
				}
			})
		})
	}
}

// A receiver refuses a chunk sent before the tree that verifies it.
func TestTreeOrderAtTheReceiver(t *testing.T) {
	//serial: sets a package-level test hook (treeNeedHook); parallel once it is per source
	src := tree(t, 3*maxData+9)
	t.Run("chunk before its tree", func(t *testing.T) {
		old := treeNeedHook
		treeNeedHook = func(size, k int64) int { return 8 } // the sender sends only the header first
		defer func() { treeNeedHook = old }()
		s, err := NewSource([]string{src})
		must(t, err)
		_, rr := session(t, s, t.TempDir(), 0)
		if rr.err == nil || !bytes.Contains([]byte(rr.err.Error()), []byte("before its tree")) {
			t.Fatalf("receiver: %v; want the chunk refused", rr.err)
		}
	})
}

// gate holds every write after the first left bytes until open closes: a
// stalled network after a burst.
type gate struct {
	net.Conn
	left int
	open chan struct{}
}

func (g *gate) Write(p []byte) (int, error) {
	if g.left <= 0 {
		<-g.open
		return g.Conn.Write(p)
	}
	n := min(len(p), g.left)
	g.left -= n
	k, err := g.Conn.Write(p[:n])
	if err != nil || n == len(p) {
		return k, err
	}
	<-g.open
	m, err := g.Conn.Write(p[n:])
	return k + m, err
}

// A chunk that verified is written while the next is on its way: with the
// network stalled after two chunks, the receive writes them (it waited
// for inFlight more before: on a slow relay the first byte came after
// 2.25 MiB).
func TestChunkLandsBeforeTheNext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := filepath.Join(t.TempDir(), "f")
		size := int64(12 * maxData)
		b := make([]byte, size)
		_, _ = rand.Read(b)
		must(t, os.WriteFile(src, b, 0o600))
		s, err := NewSource([]string{src})
		must(t, err)
		a, bb := net.Pipe()
		g := &gate{Conn: a, left: 64<<10 + 2*(maxData+5) + treeNeed(size, treeAhead), open: make(chan struct{})}
		go func() { _, _, _ = s.Serve(g); _ = a.Close() }()
		landed := make(chan int64, 1)
		done := make(chan error, 1)
		go func() {
			_, err := Receive(bb, t.TempDir(), func(n int64) {
				select {
				case landed <- n:
				default:
				}
			})
			done <- err
		}()
		select {
		case n := <-landed:
			t.Logf("%d bytes landed while the network stalled", n)
		case <-time.After(5 * time.Second):
			t.Error("no chunk landed while the next was held")
		}
		close(g.open)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

// A cut before the tree's last bytes came (version 7 sends them after
// the file's data) keeps the prefix read: the next run resumes the chunks
// it verifies instead of sending the whole file again.
func TestCutBeforeTheWholeTreeResumes(t *testing.T) {
	t.Parallel()
	src := filepath.Join(t.TempDir(), "f")
	size := int64(72 * maxData)
	b := make([]byte, size)
	_, _ = rand.Read(b)
	must(t, os.WriteFile(src, b, 0o600))
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	if _, rr := session(t, s, dst, 20*maxData); rr.err == nil {
		t.Fatal("the cut session committed")
	}
	sr, rr := session(t, s, dst, 0)
	if sr.err != nil || rr.err != nil || !rr.a.OK {
		t.Fatalf("resume: sender %+v receiver %+v", sr, rr)
	}
	if sr.sent > size*8/10 {
		t.Fatalf("the resume sent %d of %d bytes: the cut's chunks were not kept", sr.sent, size)
	}
}
