// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
	"github.com/nfltr/nfltr/send/xfer"
)

// endInbox is an inbox of its own and a source of one 3 MiB file, b.bin.
func endInbox(t *testing.T) (s *inboxd.RecvService, src *xfer.Source, b []byte) {
	t.Helper()
	dir, _, b := twoFiles(t)
	src, err := xfer.NewSource([]string{filepath.Join(dir, "b.bin")})
	if err != nil {
		t.Fatal(err)
	}
	return newRecvService(t.TempDir(), nil, nil, &inboxLog{path: filepath.Join(t.TempDir(), "inbox.jsonl")}), src, b
}

func landedIn(s *inboxd.RecvService, t *testing.T, want []byte) {
	t.Helper()
	if got, _ := os.ReadFile(filepath.Join(s.Dir, "b.bin")); !bytes.Equal(got, want) {
		t.Fatal("b.bin did not land whole")
	}
	es, err := readInboxLog(s.Log.(*inboxLog).path)
	if err != nil || len(es) == 0 || es[len(es)-1].Status != "done" || es[len(es)-1].Name != "b.bin" {
		t.Fatalf("the inbox lists %+v, %v: want b.bin done last", es, err)
	}
}

// heldClose is a session whose end nobody confirms: its Close waits, as an
// nfnet session's does up to 15 s once the sender's process has gone.
type heldClose struct {
	net.Conn
	until chan struct{}
}

func (c heldClose) Close() error { <-c.until; return c.Conn.Close() }

// A file that arrived is listed by the time its sender is told, also when the
// end of the session is never confirmed (before: the entry came with the
// confirmation, 15 s late when cp had gone; mutant recv-listed-at-the-end).
func TestInboxListsAFileBeforeItsSenderIsTold(t *testing.T) {
	t.Parallel()
	s, src, b := endInbox(t)
	until := make(chan struct{})
	defer close(until)
	r := serveAll(src, recvOver(t, func(c net.Conn) { s.Session(heldClose{c, until}) }, transferOf(t, src, 1)))[0]
	if r.err != nil || !r.a.OK {
		t.Fatalf("the transfer: %+v", r)
	}
	landedIn(s, t, b)
}

// Switched off, an inbox tells the sender of a transfer under way, and one
// that comes on a session open already, what happened and the next command,
// at once; what arrived stays, listed partial, and the next cp resumes. A
// stop for another reason says nothing (mutants recv-off-cuts,
// recv-off-takes-more, inbox-stop-says-off).
func TestInboxOffRefusesTheTransferUnderWay(t *testing.T) {
	t.Parallel()
	if why := inboxStopped(nil); why != "" {
		t.Fatalf("a process that stops says %q, want nothing: its senders go on once it is back", why)
	}
	s, src, b := endInbox(t)
	synctest.Test(t, func(t *testing.T) {
		part := make(chan struct{})
		c := recvOver(t, s.Session, transferOf(t, src, 1))
		_ = c.SetDeadline(time.Time{})
		done := make(chan served, 1)
		go func() { done <- serveAll(src, &pausedWriter{Conn: c, left: 1 << 20, at: part})[0] }()
		<-part
		began := time.Now()
		s.Stop(inboxStopped(upcli.ErrInboxOff))
		r := <-done
		if r.err != nil || r.a.OK || r.a.Message != inboxOffSaid || time.Since(began) > 2*time.Second {
			t.Fatalf("the transfer under way: %+v after %v, want the inbox's word at once", r, time.Since(began))
		}
		_ = c.Close()
		synctest.Wait() // the receive ended
		if r := serveAll(src, recvOver(t, s.Session, transferOf(t, src, 1)))[0]; r.err != nil && !errors.Is(r.err, xfer.ErrRefused) || r.a.OK || r.a.Message != inboxOffSaid {
			t.Fatalf("one that came after: %+v, want the inbox's word", r)
		}
		synctest.Wait()
	})
	if es, err := readInboxLog(s.Log.(*inboxLog).path); err != nil || len(es) != 1 || es[0].Status != "partial" || es[0].Bytes == 0 {
		t.Fatalf("the inbox lists %+v, %v: want one partial entry with its bytes", es, err)
	}
	on := newRecvService(s.Dir, nil, nil, s.Log.(*inboxLog))
	r := serveAll(src, recvOver(t, on.Session, transferOf(t, src, 1)))[0]
	if !r.a.OK || r.sent >= int64(len(b)) {
		t.Fatalf("switched on again: %+v, want the commit with only the rest sent", r)
	}
	landedIn(on, t, b)
}

// pausedWriter closes at after left bytes and waits a second for each write
// from then on.
type pausedWriter struct {
	net.Conn
	left int
	at   chan struct{}
}

func (c *pausedWriter) Write(p []byte) (int, error) {
	if c.left > 0 && c.left <= len(p) {
		close(c.at)
	}
	if c.left -= len(p); c.left <= 0 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second) // the bubble's clock
		<-ctx.Done()
		cancel()
	}
	return c.Conn.Write(p)
}

// atCommit is a recvService.writing that runs f as a commit begins: its first
// write, the intent's, is the one of no chunk.
func atCommit(f func()) func(string, int) error {
	return func(_ string, n int) error {
		if n == 0 {
			f()
		}
		return nil
	}
}

// Switched off while the files are put in place, the inbox finishes and says
// so: the sender never hears "nothing was saved" of a file that is there.
func TestInboxOffDuringTheCommitStillAnswersIt(t *testing.T) {
	t.Parallel()
	s, src, b := endInbox(t)
	began := false
	s.Writing = atCommit(func() { began = true; s.Stop(inboxOffSaid) })
	if r := serveAll(src, recvOver(t, s.Session, transferOf(t, src, 1)))[0]; r.err != nil || !r.a.OK {
		t.Fatalf("the transfer: %+v, want the commit's answer", r)
	}
	if !began {
		t.Fatal("the test's stop never ran")
	}
	landedIn(s, t, b)
}

// cp's next session after a cut goes on where the cut one stopped: when the
// receive ended with it (before: told "refused: session reset by the peer";
// mutant recv-cut-told-as-refusal), and when this end does not know of the cut
// yet (before: 30 s; mutant recv-replacement-unheard).
func TestRecvGoesOnAfterACut(t *testing.T) {
	t.Parallel()
	for name, known := range map[string]bool{"known": true, "not known yet": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, src, b := endInbox(t)
			synctest.Test(t, func(t *testing.T) {
				tr := transferOf(t, src, 1)
				first := recvOver(t, s.Session, tr)
				_ = first.SetDeadline(time.Time{})
				if known {
					if r := serveAll(src, &cutWriter{Conn: first, left: 1 << 20})[0]; r.err == nil {
						t.Fatalf("the cut session: %+v", r)
					}
					synctest.Wait()
				} else {
					at := make(chan struct{})
					hung := &silentWriter{Conn: first, left: 1 << 20, at: at, gone: make(chan struct{})}
					go func() { _, _, _ = src.Serve(hung) }()
					<-at
					time.AfterFunc(30*time.Second, func() { close(hung.gone) })
				}
				began := time.Now()
				r := serveAll(src, recvOver(t, s.Session, tr))[0]
				if r.err != nil || !r.a.OK || r.sent >= int64(len(b)) {
					t.Fatalf("the next session: %+v, want the commit with only the rest sent", r)
				}
				if took := time.Since(began); took > 5*time.Second {
					t.Fatalf("the next session was served after %v", took)
				}
				_ = first.Close()
				time.Sleep(time.Minute) // the silent one's end
			})
			landedIn(s, t, b)
		})
	}
}

// silentWriter closes at after left bytes; its writes then wait for gone.
type silentWriter struct {
	net.Conn
	left     int
	at, gone chan struct{}
}

func (c *silentWriter) Write(p []byte) (int, error) {
	if len(p) > c.left {
		if c.left >= 0 {
			c.left = -1
			close(c.at)
		}
		<-c.gone
		return 0, errors.New("gone")
	}
	c.left -= len(p)
	return c.Conn.Write(p)
}
