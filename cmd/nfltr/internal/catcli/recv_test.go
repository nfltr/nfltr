// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catproto"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// recvOver opens one session to serve (serve --recv's handler) and
// writes t after the hello.
func recvOver(t *testing.T, serve func(net.Conn), tr push.Transfer) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	go func() { serve(b); _ = b.Close() }()
	t.Cleanup(func() { _ = a.Close() })
	_ = a.SetDeadline(time.Now().Add(time.Minute))
	if ok, err := catproto.ReadHello(a, push.RecvHello); err != nil || !ok {
		t.Fatalf("hello: %v %v", ok, err)
	}
	if err := push.WriteTransfer(a, tr); err != nil {
		t.Fatal(err)
	}
	return a
}

type served struct {
	a    xfer.Answer
	sent int64
	err  error
}

// serveAll serves src on each session at once.
func serveAll(src *xfer.Source, conns ...net.Conn) []served {
	out := make([]served, len(conns))
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Go(func() {
			a, n, err := src.Serve(c)
			out[i] = served{a, n, err}
		})
	}
	wg.Wait()
	return out
}

// transferOf is cp's Transfer of s: its id, a fresh run.
func transferOf(t *testing.T, s *xfer.Source, sessions byte) push.Transfer {
	t.Helper()
	m, err := json.Marshal(s.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	tr := push.Transfer{ID: push.TransferID(m), Sessions: sessions}
	_, _ = rand.Read(tr.Run[:])
	return tr
}

func twoFiles(t *testing.T) (dir string, a, b []byte) {
	t.Helper()
	dir = t.TempDir()
	a, b = make([]byte, 1<<20+7), make([]byte, 3<<20)
	_, _ = rand.Read(a)
	_, _ = rand.Read(b)
	if err := os.WriteFile(filepath.Join(dir, "a.bin"), a, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.bin"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2021, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(dir, "a.bin"), when, when); err != nil {
		t.Fatal(err)
	}
	return dir, a, b
}

// Two sessions of one transfer (one id) are one receive: each carries a
// part (a file each) and one gets the commit's answer; the files land
// whole with their mtimes (mutant recv-one-receive-per-session). A late
// session of the committed transfer is told its answer (mutant
// recv-late-unanswered).
func TestRecvStripesOneTransferAndTellsLateSessions(t *testing.T) {
	src, a, b := twoFiles(t)
	s, err := xfer.NewSource([]string{filepath.Join(src, "a.bin"), filepath.Join(src, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	var ended atomic.Int32 // --once: after the transfer, not its first session
	serve := recvSession(inbox, func() { ended.Add(1) }, nil, nil)
	tr := transferOf(t, s, 2)
	res := serveAll(s, recvOver(t, serve, tr), recvOver(t, serve, tr))
	for deadline := stalltest.NewDeadline(5 * time.Second); ended.Load() == 0 && !deadline.Passed(); {
		time.Sleep(5 * time.Millisecond) // the receive returns after its answer went
	}
	if n := ended.Load(); n != 1 {
		t.Fatalf("--once's end ran %d times after one transfer on two sessions", n)
	}
	final := 0
	for i, r := range res {
		if r.err != nil || r.sent == 0 {
			t.Fatalf("session %d: %+v, want its part sent", i, r)
		}
		if r.a.OK && !r.a.Part {
			final++
		}
	}
	if final != 1 {
		t.Fatalf("answers %+v, want one commit", res)
	}
	for name, want := range map[string][]byte{"a.bin": a, "b.bin": b} {
		got, err := os.ReadFile(filepath.Join(inbox, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s did not land whole: %v", name, err)
		}
	}
	if fi, err := os.Stat(filepath.Join(inbox, "a.bin")); err != nil || fi.ModTime().Year() != 2021 {
		t.Fatalf("a.bin's mtime: %v %v", fi.ModTime(), err)
	}
	late := serveAll(s, recvOver(t, serve, tr))[0]
	if late.err != nil || !late.a.OK || late.sent != 0 {
		t.Fatalf("late session: %+v, want the commit's answer and nothing sent", late)
	}
}

// A transfer naming an entry that exists is refused whole, and a late
// session of it is told the refusal.
func TestRecvRefusesAnExistingName(t *testing.T) {
	src, _, _ := twoFiles(t)
	s, err := xfer.NewSource([]string{filepath.Join(src, "a.bin")})
	if err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	if err := os.WriteFile(filepath.Join(inbox, "a.bin"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	serve := recvSession(inbox, nil, nil, nil)
	tr := transferOf(t, s, 1)
	for i := range 2 {
		r := serveAll(s, recvOver(t, serve, tr))[0]
		if r.err != nil || r.a.OK || r.a.Message == "" {
			t.Fatalf("session %d: %+v, want a refusal", i, r)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(inbox, "a.bin")); string(b) != "mine" {
		t.Fatalf("a.bin changed: %q", b)
	}
}

// A cut transfer's verified part stays in the stage: the next cp of
// the same files (another run, at once) takes over the cut run's receive,
// still under way (its sender hangs, not yet seen dead), and sends only
// the rest. (A one-session sender seen cut ends its receive at once: the
// next cp then took it over only sometimes, and recv-rerun-told-old-end
// was missed on CI.)
func TestRecvResumesAcrossTransfers(t *testing.T) {
	src, _, b := twoFiles(t)
	s, err := xfer.NewSource([]string{filepath.Join(src, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	serve := recvSession(inbox, nil, nil, nil)
	stalled := make(chan struct{})
	c := &stallWriter{Conn: recvOver(t, serve, transferOf(t, s, 1)), left: 2 << 20, stalled: stalled, once: new(sync.Once)}
	go func() { _, _, _ = s.Serve(c) }()
	<-stalled
	r := serveAll(s, recvOver(t, serve, transferOf(t, s, 1)))[0]
	if r.err != nil || !r.a.OK || r.sent >= int64(len(b)) {
		t.Fatalf("resumed: %+v, want a commit sending less than %d", r, len(b))
	}
	if got, _ := os.ReadFile(filepath.Join(inbox, "b.bin")); !bytes.Equal(got, b) {
		t.Fatal("b.bin did not land whole")
	}
}

// cutWriter fails every write after left bytes.
type cutWriter struct {
	net.Conn
	left int
}

func (c *cutWriter) Write(p []byte) (int, error) {
	if len(p) > c.left {
		n, _ := c.Conn.Write(p[:c.left])
		c.left = 0
		_ = c.Conn.Close()
		return n, errors.New("cut")
	}
	c.left -= len(p)
	return c.Conn.Write(p)
}

var _ io.Writer = (*cutWriter)(nil)

// Two small files over sessions opened one after another (cp's timing
// to another machine: the first answered before the second opens) commit
// on the second, or at most one more (before: every session was
// answered Part, cp exited 6).
func TestRecvCommitsSessionsOpenedOneAfterAnother(t *testing.T) {
	src, a, b := twoFiles(t)
	s, err := xfer.NewSource([]string{filepath.Join(src, "a.bin"), filepath.Join(src, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	serve := recvSession(inbox, nil, nil, nil)
	tr := transferOf(t, s, 2)
	for i := 1; ; i++ {
		r := serveAll(s, recvOver(t, serve, tr))[0]
		if r.err != nil {
			t.Fatalf("session %d: %v", i, r.err)
		}
		if r.a.OK {
			break
		}
		if i == 3 {
			t.Fatalf("%d sessions answered %+v, none the commit", i, r.a)
		}
	}
	for name, want := range map[string][]byte{"a.bin": a, "b.bin": b} {
		if got, err := os.ReadFile(filepath.Join(inbox, name)); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s did not land whole: %v", name, err)
		}
	}
}

// A cp re-run while the cut run's receive is still under way (its
// sessions not yet seen dead: a SIGKILLed cp) is served by a receive of
// its own, resumed from the stage, and gets the commit (before: its
// sessions joined the cut run's receive, waited on its dead sessions or
// were answered Part, and cp exited 6; TestToolParity "cp after the
// cut"; mutant recv-rerun-joins-the-cut-run).
func TestRecvRerunTakesOverAStalledRun(t *testing.T) {
	src, _, b := twoFiles(t)
	s, err := xfer.NewSource([]string{filepath.Join(src, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		var ended atomic.Int32
		serve := recvSession(inbox, func() { ended.Add(1) }, nil, nil)
		cut := transferOf(t, s, 2)
		stalled, once, gone := make(chan struct{}), new(sync.Once), make(chan struct{})
		for range 2 {
			c := &stallWriter{Conn: recvOver(t, serve, cut), left: 1 << 20, stalled: stalled, once: once, gone: gone}
			go func() { _, _, _ = s.Serve(c) }()
		}
		<-stalled
		began := time.Now()
		tr := transferOf(t, s, 2)
		serveAll(s, recvOver(t, serve, tr), recvOver(t, serve, tr))
		if took := time.Since(began); took > time.Second {
			t.Fatalf("the re-run got its answer after %v while the cut run's sessions hang, want it at once", took)
		}
		if got, _ := os.ReadFile(filepath.Join(inbox, "b.bin")); !bytes.Equal(got, b) {
			t.Fatal("b.bin did not land whole")
		}
		close(gone)
		time.Sleep(time.Minute) // every session ended
		if n := ended.Load(); n != 1 {
			t.Fatalf("--once's end ran %d times, want once: after the re-run's commit, not the cut run", n)
		}
	})
}

// stallWriter blocks every write after left bytes (a SIGKILLed sender
// whose session is not yet seen dead); the first to stall closes stalled.
type stallWriter struct {
	net.Conn
	left    int
	stalled chan struct{}
	once    *sync.Once
	gone    chan struct{} // its session ends
}

func (c *stallWriter) Write(p []byte) (int, error) {
	if len(p) > c.left {
		c.once.Do(func() { close(c.stalled) })
		<-c.gone
		return 0, io.ErrClosedPipe
	}
	c.left -= len(p)
	return c.Conn.Write(p)
}
