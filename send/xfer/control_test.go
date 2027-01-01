// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// pipeSession runs one transfer of s into o.Dir, the sender's side through
// serve, the receiver's ReceiveFrom with o.
func pipeSession(t *testing.T, o Receiving, serve func(net.Conn) (Answer, int64, error)) (result, result) {
	t.Helper()
	a, b := net.Pipe()
	var sr result
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sr.a, sr.sent, sr.err = serve(a)
		_ = a.Close()
	}()
	var rr result
	rr.a, rr.err = ReceiveFrom(context.Background(), one{b}, o)
	_ = b.Close()
	wg.Wait()
	return sr, rr
}

// A cancelled send ends before its next data frame, the receiver told (ErrRefused, its stage kept); the next
// session of the offer resumes from what it verified.
func TestServeContextCancelsAndResumes(t *testing.T) {
	t.Parallel()
	src := tree(t, 4<<20)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	sr, rr := pipeSession(t, Receiving{Dir: dst}, func(c net.Conn) (Answer, int64, error) {
		return s.ServeContext(ctx, c, Serving{File: func(int, int64) { cancel() }})
	})
	if !errors.Is(sr.err, ErrCancelled) || !errors.Is(sr.err, context.Canceled) {
		t.Fatalf("sender %+v: want ErrCancelled", sr)
	}
	if !errors.Is(rr.err, ErrRefused) || !errors.Is(rr.err, ErrCancelled) {
		t.Fatalf("receiver %+v: want the sender's cancel, refused", rr)
	}
	sr2, rr2 := session(t, s, dst, 0)
	if sr2.err != nil || !rr2.a.OK || sr2.sent >= 4<<20 || sr.sent+sr2.sent > 4<<20+maxData {
		t.Fatalf("resumed: sender %+v, receiver %+v (first sent %d)", sr2, rr2, sr.sent)
	}
	if digest(t, src) != digest(t, filepath.Join(dst, filepath.Base(src))) {
		t.Fatal("received tree differs")
	}
}

// Each end reports each file's progress: the sender the bytes of each
// data frame with its entry, the receiver each entry's bytes verified,
// ending at its size, and the manifest before them.
func TestFileProgress(t *testing.T) {
	t.Parallel()
	src := tree(t, 1<<20)
	s, err := NewSource([]string{src})
	must(t, err)
	sent, done := map[int]int64{}, map[int]int64{}
	var m Manifest
	o := Receiving{Dir: t.TempDir(), Manifest: func(x Manifest) { m = x }, File: func(i int, d, size int64) {
		if d > size || d < done[i] {
			t.Errorf("entry %d: %d of %d after %d", i, d, size, done[i])
		}
		done[i] = d
	}}
	sr, rr := pipeSession(t, o, func(c net.Conn) (Answer, int64, error) {
		return s.ServeWith(c, Serving{File: func(i int, n int64) { sent[i] += n }})
	})
	if sr.err != nil || !rr.a.OK {
		t.Fatalf("sender %+v, receiver %+v", sr, rr)
	}
	if len(m.Entries) != len(s.Manifest.Entries) {
		t.Fatalf("manifest of %d entries, want %d", len(m.Entries), len(s.Manifest.Entries))
	}
	for i, e := range s.Manifest.Entries {
		if e.Dir || e.Size == 0 {
			continue
		}
		if sent[i] != e.Size || done[i] != e.Size {
			t.Errorf("%s: sent %d, done %d, want %d", e.Path, sent[i], done[i], e.Size)
		}
	}
}

// RemoveStage removes a cut receive's stage, once and again (no error),
// and refuses, removing nothing, a bad digest, a stage another receive
// holds, and one whose commit stopped part way.
func TestRemoveStage(t *testing.T) {
	t.Parallel()
	s, err := NewSource([]string{tree(t, 1<<20)})
	must(t, err)
	sum, err := s.Sum()
	must(t, err)
	dst := t.TempDir()
	if _, rr := session(t, s, dst, 600<<10); rr.err == nil {
		t.Fatal("the cut session committed")
	}
	stage := filepath.Join(dst, StagePrefix+sum[:16])
	if _, err := os.Stat(stage); err != nil {
		t.Fatalf("no stage after a cut: %v", err)
	}
	if err := RemoveStage(dst, "nope"); err == nil {
		t.Fatal("a bad digest was taken")
	}
	root, err := os.OpenRoot(dst)
	must(t, err)
	defer root.Close() //nolint:errcheck
	lk, err := lockStage(root, StagePrefix+sum[:16])
	must(t, err)
	var busy *StageBusyError
	if err := RemoveStage(dst, sum); !errors.As(err, &busy) {
		t.Fatalf("a held stage: %v, want StageBusyError", err)
	}
	release(lk)
	in := filepath.Join(stage, intentName)
	must(t, os.WriteFile(in, []byte(`{"manifest":"`+sum+`"}`), 0o600))
	if err := RemoveStage(dst, sum); !errors.Is(err, ErrCommitting) {
		t.Fatalf("a stage mid-commit: %v, want ErrCommitting", err)
	}
	must(t, os.Remove(in))
	for range 2 {
		if err := RemoveStage(dst, sum); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stage is still there: %v", err)
	}
}

// A receive into a file system with less free space than the offer's
// bytes not yet held is refused, nothing written, the sender told what
// to free (*NoSpaceError, ErrRefused).
func TestReceiveRefusesWithoutSpace(t *testing.T) {
	//serial: sets a package-level test hook (diskFree); parallel once it is per receive
	src := tree(t, 1<<20)
	s, err := NewSource([]string{src})
	must(t, err)
	_, total := s.Files()
	diskFree = func(string) (int64, bool) { return total - 1, true }
	defer func() { diskFree = freeSpace }()
	dst := t.TempDir()
	sr, rr := session(t, s, dst, 0)
	var ns *NoSpaceError
	if !errors.As(rr.err, &ns) || !errors.Is(rr.err, ErrRefused) || ns.Need != total || sr.a.OK || !strings.Contains(sr.a.Message, "free 1 bytes there") {
		t.Fatalf("sender %+v, receiver %+v: want NoSpaceError, the sender told", sr, rr)
	}
	if _, err := os.Lstat(filepath.Join(dst, filepath.Base(src))); err == nil {
		t.Fatal("a refused receive wrote its files")
	}
	diskFree = func(string) (int64, bool) { return total, true }
	if sr, rr := session(t, s, dst, 0); sr.err != nil || !rr.a.OK {
		t.Fatalf("with the space: sender %+v, receiver %+v", sr, rr)
	}
}

// A name the receiving directory holds refuses the receive: ErrExists,
// exported, naming it.
func TestReceiveRefusesAnExistingName(t *testing.T) {
	t.Parallel()
	src := tree(t, 1<<10)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dst, filepath.Base(src)), nil, 0o600))
	_, rr := session(t, s, dst, 0)
	if !errors.Is(rr.err, ErrExists) || !strings.Contains(rr.err.Error(), filepath.Base(src)) {
		t.Fatalf("receiver %+v: want ErrExists naming %s", rr, filepath.Base(src))
	}
}

// countAt counts the bytes read through it.
type countAt struct {
	r io.ReaderAt
	n *atomic.Int64
}

func (c countAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.n.Add(int64(n))
	return n, err
}

// A resumed file is not read back whole at the commit: only the part the
// stage held (verified when the receive began), not the chunks this
// receive verified on arrival and wrote. Another program's write after
// them (the file's mtime changed) has the whole file read back, and a bad
// chunk refuses the commit (ErrUnverified).
func TestResumeReadsBackOnlyWhatItDidNotWrite(t *testing.T) {
	//serial: sets a package-level test hook (readBack, afterWrite); parallel once they are per receive
	const size = 16 * maxData
	src := tree(t, size)
	s, err := NewSource([]string{src})
	must(t, err)
	for _, touch := range []bool{false, true} {
		dst := t.TempDir()
		if _, rr := session(t, s, dst, size/2); rr.err == nil {
			t.Fatal("the cut session committed")
		}
		var read atomic.Int64
		readBack = func(_ string, r io.ReaderAt) io.ReaderAt { return countAt{r, &read} }
		if touch {
			afterWrite = func(f *os.File, off int64) {
				if off == size-maxData { // its last chunk: written by this receive
					_, _ = f.WriteAt([]byte("another program"), off+5)
					later := time.Now().Add(time.Hour)
					must(t, os.Chtimes(f.Name(), later, later))
				}
			}
		}
		sr, rr := session(t, s, dst, 0)
		readBack, afterWrite = nil, nil
		if touch {
			if rr.a.OK || !errors.Is(rr.err, ErrUnverified) {
				t.Fatalf("touched: receiver %+v, want the commit refused, ErrUnverified", rr)
			}
			continue
		}
		if rr.err != nil || !rr.a.OK {
			t.Fatalf("sender %+v, receiver %+v", sr, rr)
		}
		_, total := s.Files()
		if read.Load() != total-sr.sent || read.Load() <= 0 || read.Load() >= size {
			t.Fatalf("read back %d bytes, want the %d the stage held", read.Load(), total-sr.sent)
		}
		if digest(t, src) != digest(t, filepath.Join(dst, filepath.Base(src))) {
			t.Fatal("received tree differs")
		}
	}
}

// half is a session through a relay whose far end ended it: the end arrived,
// and the relay goes on taking what is written, for nobody.
type half struct {
	net.Conn
	left  int           // the bytes until that end
	ended chan struct{} // closed once the end was read
}

func (h *half) Write(b []byte) (int, error) {
	if h.left -= len(b); h.left > 0 {
		return h.Conn.Write(b)
	}
	_ = h.Conn.Close()
	<-h.ended
	return len(b), nil
}

func (h *half) Read(b []byte) (int, error) {
	n, err := h.Conn.Read(b)
	if err != nil {
		close(h.ended)
		err = io.EOF
	}
	return n, err
}

// TestReceiverGoneEndsTheSend: a receiver that ended the session without an
// answer (its machine restarts) gets no more of the file, and its sender does
// not take the end for one that may have come after the last byte.
func TestReceiverGoneEndsTheSend(t *testing.T) {
	t.Parallel()
	src := filepath.Join(t.TempDir(), "big.bin")
	must(t, os.WriteFile(src, make([]byte, 64<<20), 0o600))
	s, err := NewSource([]string{src})
	must(t, err)
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = ReceiveFrom(t.Context(), one{b}, Receiving{Dir: t.TempDir()})
	}()
	asked := false
	_, n, err := s.ServeContext(t.Context(), &half{a, 4 << 20, make(chan struct{})}, Serving{Asked: func() { asked = true }})
	<-done
	if !errors.Is(err, io.ErrUnexpectedEOF) || asked || n > 6<<20 {
		t.Errorf("%d MiB written for nobody, everything sent %v: %v", n>>20, asked, err)
	}
}

// TestLeaveEndsBetweenChunks: a sender that leaves its session for another
// (Serving.Leave) is asked before each chunk, with what is left of the set the
// receiver asked for; it stops between two chunks, and the next session brings
// the rest: no chunk goes twice, and none is missing. A session whose last
// chunk went is not asked again.
func TestLeaveEndsBetweenChunks(t *testing.T) {
	t.Parallel()
	const size = 5*maxData + 100
	src, dst := t.TempDir(), t.TempDir()
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i / maxData)
	}
	must(t, os.WriteFile(filepath.Join(src, "a.bin"), data, 0o600))
	must(t, os.WriteFile(filepath.Join(src, "b.bin"), []byte("b"), 0o600))
	s, err := NewSource([]string{filepath.Join(src, "a.bin"), filepath.Join(src, "b.bin")})
	must(t, err)
	type served struct {
		a    Answer
		n    int64
		err  error
		left []int64
	}
	ends, sessions := make(chan served, 9), 0
	open := func(leave bool) Session {
		sessions++
		a, b := net.Pipe()
		go func() {
			var r served
			r.a, r.n, r.err = s.ServeWith(a, Serving{Leave: func(left int64, _ <-chan struct{}) bool {
				r.left = append(r.left, left)
				return leave && left <= size+1-2*maxData
			}})
			_ = a.Close()
			ends <- r
		}()
		return one{b}
	}
	a, err := ReceiveFrom(t.Context(), open(true), Receiving{Dir: dst, Outage: time.Second, Open: func(context.Context) (Session, error) { return open(false), nil }})
	if err != nil || !a.OK {
		t.Fatalf("the receive: %+v, %v", a, err)
	}
	if sessions != 2 {
		t.Fatalf("%d sessions, want 2", sessions)
	}
	first, second := <-ends, <-ends
	all := []int64{size + 1, size + 1 - maxData, size + 1 - 2*maxData, size + 1 - 3*maxData, size + 1 - 4*maxData, size + 1 - 5*maxData, 1}
	if !errors.Is(first.err, ErrMoved) || first.n != 2*maxData || !slices.Equal(first.left, all[:3]) {
		t.Errorf("the session that was left: %d bytes, asked with %d, %v", first.n, first.left, first.err)
	}
	if second.err != nil || !second.a.OK || second.n != size+1-2*maxData || !slices.Equal(second.left, all[2:]) {
		t.Errorf("the next one: %d bytes, asked with %d, %+v, %v", second.n, second.left, second.a, second.err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "a.bin")); err != nil || !bytes.Equal(got, data) {
		t.Errorf("the file is not the one that was sent: %d bytes, %v", len(got), err)
	}
}

// TestFullDiskIsNamedToBoth: a disk that is full at a write is named to
// both sides, wherever the write is before a name is in place: a chunk in
// the middle, the files' sync, the intent record. The sender stops there and
// reads no path of the receiver's.
func TestFullDiskIsNamedToBoth(t *testing.T) {
	//serial: sets a package-level test hook (stageSync)
	src := filepath.Join(t.TempDir(), "big.bin")
	must(t, os.WriteFile(src, make([]byte, 64<<20), 0o600))
	s, err := NewSource([]string{src})
	must(t, err)
	_, total := s.Files()
	if a := refusal(fullDisk(fmt.Errorf("mkdirat .nfltr-send-1: %w", syscall.ENOSPC), "/d", 9), "/d"); !strings.Contains(a.Message, "has no bytes free and this transfer needs 9") {
		t.Errorf("no room for the stage itself: the sender is told %q", a.Message)
	}
	if a := refusal(&os.PathError{Op: "write", Path: "/d/.nfltr-send-1/x", Err: syscall.EIO}, "/d/"); a.Message != "write .nfltr-send-1/x: "+syscall.EIO.Error() {
		t.Errorf("a failing disk: the sender is told %q", a.Message)
	}
	for _, at := range []string{"chunk", "sync", "intent"} {
		t.Run(at, func(t *testing.T) {
			dst := t.TempDir()
			full := func(name string) error {
				return &os.PathError{Op: "write", Path: filepath.Join(dst, name), Err: syscall.ENOSPC}
			}
			if at == "sync" {
				stageSync = func(*os.Root, []string) error { return full("big.bin") }
				defer func() { stageSync = syncStage }()
			}
			o := Receiving{Dir: dst}
			got := 0
			o.Writing = func(name string, n int) error {
				if got += n; at == "chunk" && got > 1<<20 || at == "intent" && n == 0 {
					return full(name)
				}
				return nil
			}
			a, b := net.Pipe()
			type sent struct {
				a   Answer
				n   int64
				err error
			}
			done := make(chan sent, 1)
			go func() {
				ans, n, err := s.ServeContext(t.Context(), a, Serving{})
				_ = a.Close()
				done <- sent{ans, n, err}
			}()
			_, err := ReceiveFrom(t.Context(), one{b}, o)
			sr := <-done
			var ns *NoSpaceError
			if !errors.As(err, &ns) || !errors.Is(err, ErrRefused) || ns.Need != total || ns.Free != -1 {
				t.Errorf("the receiver is told %v, want a NoSpaceError of %d bytes", err, total)
			}
			if sr.err != nil || sr.a.OK || !strings.Contains(sr.a.Message, "bytes free and this transfer needs") || strings.Contains(sr.a.Message, dst) {
				t.Errorf("the sender is told %+v, %v; want the space named and no path of the receiver's", sr.a, sr.err)
			}
			if at == "chunk" && sr.n > total/2 {
				t.Errorf("the sender sent %d of %d bytes to a full disk", sr.n, total)
			}
			if _, err := os.Lstat(filepath.Join(dst, "big.bin")); err == nil {
				t.Error("the refused receive wrote its file")
			}
		})
	}
}
