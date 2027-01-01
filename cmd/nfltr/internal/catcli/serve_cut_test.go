// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// cutSession is a session nfltr serve's front accepted from its queue
// whose carrier (the relay) cut the client's upload after sent: its reads
// give sent, then link.ErrReset. That is what the agent's queue hands the
// front at a cut: the end-to-end TLS reads the relay's end between two
// records as tlsend.ErrTruncated, peerlink.Join resets the queue's conn
// on it, and QueueConn.Read then returns the bytes written before the
// reset and link.ErrReset (relay client agent queue.go: "link.ErrReset at
// a cut"), never io.EOF, which is the client's own half close.
type cutSession struct {
	net.Conn
	sent  []byte
	read  atomic.Bool
	reset atomic.Bool
}

func (c *cutSession) Read(p []byte) (int, error) {
	if c.read.CompareAndSwap(false, true) {
		return copy(p, c.sent), nil
	}
	return 0, link.ErrReset
}

func (c *cutSession) CloseWrite() error { return nil }
func (c *cutSession) Reset() error      { c.reset.Store(true); return c.Conn.Close() }

// newCutSession is a cutSession whose writes (the served side's bytes
// back) are read and dropped.
func newCutSession(t *testing.T, sent string) *cutSession {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	go func() { _, _ = io.Copy(io.Discard, b) }()
	return &cutSession{Conn: a, sent: []byte(sent)}
}

// The upload of a longer SQL script, as far as the relay let it through.
const cutUpload = "BEGIN; DELETE FROM orders; -- "

// TestRelayCannotEndAForwardedUploadCleanlyAtTheTarget: nfltr serve
// <service> --forward host:port with --max-sessions, --session-timeout or
// --once serves its sessions through the front (front.session), not
// through the agent's own join. As that join does (peerlink.Join: an RST
// on a TCP conn), the front's pump resets the target when the session's
// read fails: a target that read the truncated upload and then a clean
// end of stream would take it as complete (a database restore, an SMTP
// DATA, a body read until close, a `nc -l > file`).
func TestRelayCannotEndAForwardedUploadCleanlyAtTheTarget(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	type end struct {
		got []byte
		err error
	}
	target := make(chan end, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			target <- end{nil, err}
			return
		}
		defer c.Close() //nolint:errcheck
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		got, err := io.ReadAll(c) // nil: the stream ended cleanly (a FIN)
		target <- end{got, err}
	}()

	f := &front{max: 2} // --max-sessions 2: limited, so the front serves the queue
	if !f.limited() {
		t.Fatal("--max-sessions does not take the front")
	}
	q := &memQueue{conns: make(chan net.Conn), done: make(chan struct{})}
	defer q.Close() //nolint:errcheck
	f.run(ln.Addr().String(), q)
	q.conns <- newCutSession(t, cutUpload)

	e := <-target
	if e.err == nil {
		t.Fatalf("the relay cut the client's upload after %d bytes (the session's read failed: %v), yet the --forward target read %q and then a clean end of its stream (a FIN: io.ReadAll returned nil): the front's pump dropped the cut and half closed the target, which takes the truncated upload as complete",
			len(cutUpload), link.ErrReset, e.got)
	}
}

// TestRelayCannotEndAServeStdioSessionCleanly: nfltr serve <service> with
// no mode is "netcat -l": one session to this process's stdin and stdout,
// then exit (nfltr serve drop --address > backup.sql). The front tells
// the command only that the session is over, so the session's failure is
// kept for its exit status (serveFlags.stdio, stdioExit). At a relay's
// cut of the upload stdout is not closed as at the client's own end, the
// session is reset, the session does not wait for stdin, and the command
// exits 6 saying its output is a part: as nfltr-pipe listen, the same
// tool over the same SDK, which leaves stdout open at a failure and exits
// with the cut's code.
func TestRelayCannotEndAServeStdioSessionCleanly(t *testing.T) {
	t.Parallel()
	inR, inW, err := os.Pipe() // stdin at its end (</dev/null)
	if err != nil {
		t.Fatal(err)
	}
	_ = inW.Close()
	defer inR.Close() //nolint:errcheck
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outR.Close() //nolint:errcheck
	type read struct {
		got []byte
		err error
	}
	stdout := make(chan read, 1)
	go func() {
		got, err := io.ReadAll(outR) // returns at the end of file: every writer closed
		stdout <- read{got, err}
	}()

	ended := make(chan struct{})
	// serveFlags.load's stdio mode: fr.once, fr.max, fr.serveConn = true, 1, v.stdio
	var v serveFlags
	f := &front{once: true, max: 1, done: func() { close(ended) }, serveConn: func(c net.Conn) { v.stdioSession(c, inR, outW) }}
	q := &memQueue{conns: make(chan net.Conn), done: make(chan struct{})}
	defer q.Close() //nolint:errcheck
	f.run("", q)
	s := newCutSession(t, cutUpload)
	q.conns <- s
	<-ended // the front's only word to the command: the session is over
	var msg strings.Builder
	if code := v.stdioExit(io.Discard, true); code != 0 {
		t.Errorf("exit %d after a signal stopped the run, want 0", code)
	}
	if code := v.stdioExit(&msg, false); code != 6 || !strings.Contains(msg.String(), "only a part of what the client sent") {
		t.Errorf("the command's exit after the cut session: %d %q, want 6 (reset) and that stdout holds a part", code, msg.String())
	}
	if !s.reset.Load() {
		t.Error("the cut session was not reset")
	}

	// Was stdout closed by the session? Closing it here tells: a second
	// close of an *os.File is os.ErrClosed.
	closedBySession := errors.Is(outW.Close(), os.ErrClosed)
	r := <-stdout
	if closedBySession {
		t.Fatalf("the relay cut the client's upload after %d bytes (the session's read failed: %v), yet nfltr serve's stdio session closed its stdout as at a clean end: the reader of stdout read %q and then end of file (%s)",
			len(cutUpload), link.ErrReset, r.got, fmt.Sprint(r.err))
	}
	if string(r.got) != cutUpload {
		t.Errorf("stdout got %q, want what arrived before the cut, %q", r.got, cutUpload)
	}
}

// TestServeStdioCleanSessionExitsZero: a session both sides ended closes
// stdout after the client's bytes and the command exits 0.
func TestServeStdioCleanSessionExitsZero(t *testing.T) {
	t.Parallel()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = inW.Close()
	defer inR.Close() //nolint:errcheck
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outR.Close() //nolint:errcheck
	client, served := net.Pipe()
	defer client.Close() //nolint:errcheck
	go func() {
		_, _ = io.WriteString(client, cutUpload)
		_ = client.Close() // net.Pipe: the reader's io.EOF, a clean end
	}()
	var v serveFlags
	v.stdioSession(served, inR, outW)
	got, err := io.ReadAll(outR) // returns: pump closed stdout
	if string(got) != cutUpload || err != nil {
		t.Fatalf("stdout: %q, %v; want %q and its end", got, err, cutUpload)
	}
	if code := v.stdioExit(io.Discard, false); code != 0 {
		t.Fatalf("exit %d after a clean session, want 0", code)
	}
}

// resetSeen is a session whose client sends one byte and then nothing,
// and that records how the front ended it: its read ends with that.
type resetSeen struct {
	net.Conn
	sent  atomic.Bool
	ended chan struct{}
	once  sync.Once
	how   string // reset, half close or close: the first of them
}

func newResetSeen(c net.Conn) *resetSeen { return &resetSeen{Conn: c, ended: make(chan struct{})} }

func (c *resetSeen) Read(p []byte) (int, error) {
	if c.sent.CompareAndSwap(false, true) {
		p[0] = '?'
		return 1, nil
	}
	<-c.ended
	return 0, link.ErrReset
}

func (c *resetSeen) end(how string) error {
	c.once.Do(func() { c.how = how; close(c.ended) })
	return nil
}
func (c *resetSeen) CloseWrite() error { return c.end("half close") }
func (c *resetSeen) Reset() error      { return c.end("reset") }
func (c *resetSeen) Close() error      { return c.end("close") }

// wantReset waits for the front to end c and fails unless it reset it.
func (c *resetSeen) wantReset(t *testing.T) {
	t.Helper()
	<-c.ended
	if c.how != "reset" {
		t.Fatalf("the front ended the session with a %s: its client reads a clean end; want a reset", c.how)
	}
}

// TestFrontResetsTheSessionWhenItsTargetResets: the other direction of
// the same rule. A --forward target that resets its connection (it
// crashed mid-answer) is a failure for the client, which must not read
// the part of the answer it got and then a clean end.
func TestFrontResetsTheSessionWhenItsTargetResets(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()                //nolint:errcheck
		_, _ = c.Read(make([]byte, 1)) // the session is joined (an RST before that fails the dial)
		_, _ = io.WriteString(c, "250-partial answer")
		_ = c.(*net.TCPConn).SetLinger(0) // an RST
	}()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	go func() { _, _ = io.Copy(io.Discard, b) }()
	s := newResetSeen(a)
	f := &front{max: 2}
	q := &memQueue{conns: make(chan net.Conn), done: make(chan struct{})}
	defer q.Close() //nolint:errcheck
	f.run(ln.Addr().String(), q)
	q.conns <- s
	s.wantReset(t)
}

// TestFrontResetsTheSessionWhenItsTargetIsDown: a --forward target that
// cannot be dialled is a failure for the client too, not a clean end of no
// bytes (after which nfltr pipe exits 0 with nothing).
func TestFrontResetsTheSessionWhenItsTargetIsDown(t *testing.T) {
	t.Parallel()
	down := net.JoinHostPort("127.0.0.1", strconv.Itoa(nfltrtestbin.RefusedPort(t))) // nothing listens there
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	s := newResetSeen(a)
	f := &front{max: 2}
	q := &memQueue{conns: make(chan net.Conn), done: make(chan struct{})}
	defer q.Close() //nolint:errcheck
	f.run(down, q)
	q.conns <- s
	s.wantReset(t)
}
