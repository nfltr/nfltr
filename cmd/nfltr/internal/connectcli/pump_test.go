// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/catproto"
	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// pipeSession is a Session over one end of net.Pipe.
type pipeSession struct {
	net.Conn
	wc chan struct{}
}

func (p pipeSession) CloseWrite() error     { return nil }
func (p pipeSession) Reset() error          { return p.Close() }
func (p pipeSession) Done() <-chan struct{} { return p.wc }

// TestPumpResetVersusLocalEnd: a session cut is a reset; a local side
// that stops reading resets the session, and Pump reports no failure.
func TestPumpResetVersusLocalEnd(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	go func() { _, _ = b.Write([]byte("hi")); _ = b.Close() }() // the remote vanishes: io.EOF on a pipe is a clean end
	var out bytes.Buffer
	_, got, err := Pump(pipeSession{a, make(chan struct{})}, strings.NewReader(""), &out, func() {})
	if err != nil || got != 2 || out.String() != "hi" {
		t.Fatalf("clean end: %d %q %v", got, out.String(), err)
	}

	a, b = net.Pipe()
	cut := &cutConn{Conn: a}
	go func() { _, _ = b.Write([]byte("x")) }()
	_, _, err = Pump(pipeSession{cut, make(chan struct{})}, blockingReader{}, io.Discard, func() {})
	var oe *nfnet.Error
	if !errors.As(err, &oe) || oe.Code != nfnet.CodeReset {
		t.Fatalf("cut session: %v, want a reset", err)
	}

	a, b = net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, b) }()
	go func() { _, _ = b.Write([]byte("y")) }()
	_, _, err = Pump(pipeSession{a, make(chan struct{})}, blockingReader{}, failingWriter{}, func() {})
	if err != nil {
		t.Fatalf("local side stopped reading: %v, want no failure", err)
	}
}

type blockingReader struct{}

func (blockingReader) Read([]byte) (int, error) { select {} }

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("local side gone") }

// cutConn reads one byte, then fails as a lost connection does.
type cutConn struct {
	net.Conn
	n int
}

func (c *cutConn) Read(p []byte) (int, error) {
	if c.n > 0 {
		return 0, errors.New("connection lost")
	}
	c.n++
	return c.Conn.Read(p[:1])
}

// ackSession is a Session whose Write is acknowledged on wrote and whose
// Read returns reply only after that acknowledgement, then EOF; the
// session is already over (Done) when the reply is read.
type ackSession struct {
	reply string
	wrote chan struct{}
	ended chan struct{}
	read  bool
}

func (s *ackSession) Write(p []byte) (int, error) { close(s.wrote); return len(p), nil }
func (s *ackSession) Read(p []byte) (int, error) {
	if s.read {
		return 0, io.EOF
	}
	<-s.wrote
	s.read = true
	close(s.ended)
	return copy(p, s.reply), nil
}
func (s *ackSession) Close() error          { return nil }
func (s *ackSession) CloseWrite() error     { return nil }
func (s *ackSession) Reset() error          { return nil }
func (s *ackSession) Done() <-chan struct{} { return s.ended }

// gatedReader returns data, then blocks (stdin stays open) until released.
type gatedReader struct {
	data    string
	release chan struct{}
	done    bool
}

func (g *gatedReader) Read(p []byte) (int, error) {
	if !g.done {
		g.done = true
		return copy(p, g.data), nil
	}
	<-g.release
	return 0, io.EOF
}

// TestPumpCountsFinalWhenRemoteEndsFirst: Pump returns when the remote
// ended the session and its answer is copied, while the upload copy is
// still blocked on an open stdin. The counts it returns (they go in the
// close event) must still include every byte already written to s.
func TestPumpCountsFinalWhenRemoteEndsFirst(t *testing.T) {
	t.Parallel()
	s := &ackSession{reply: "HELLO:5", wrote: make(chan struct{}), ended: make(chan struct{})}
	in := &gatedReader{data: "hello", release: make(chan struct{})}
	defer close(in.release)
	var out bytes.Buffer
	sent, received, err := Pump(s, in, &out, func() {})
	if err != nil || sent != 5 || received != 7 || out.String() != "HELLO:5" {
		t.Fatalf("sent %d received %d err %v out %q, want sent 5 received 7 (bytes written to the session and delivered)", sent, received, err, out.String())
	}
}

// refusedSession is a session the peer closed whole after a refusal: a
// write fails at once (link's plain io.ErrClosedPipe), the read, which
// comes later, returns the refusal.
type refusedSession struct{ wrote chan struct{} }

func (s refusedSession) Write([]byte) (int, error) { close(s.wrote); return 0, io.ErrClosedPipe }
func (s refusedSession) Read([]byte) (int, error) {
	<-s.wrote
	return 0, &nfnet.Error{Code: nfnet.CodeE2EEClientRefused}
}
func (refusedSession) Close() error          { return nil }
func (refusedSession) CloseWrite() error     { return nil }
func (refusedSession) Reset() error          { return nil }
func (refusedSession) Done() <-chan struct{} { return nil }

// TestPumpRefusalWinsOverAWriteAfterClose: the agent refuses this
// machine and closes the session whole; the upload's write fails before
// the refusal is read, and the refusal is still what Pump reports (exit
// 10, not a reset: connect conformance TestOrgMode on Linux).
func TestPumpRefusalWinsOverAWriteAfterClose(t *testing.T) {
	t.Parallel()
	_, _, err := Pump(refusedSession{make(chan struct{})}, strings.NewReader("hello"), io.Discard, func() {})
	var oe *nfnet.Error
	if !errors.As(err, &oe) || oe.Code != nfnet.CodeE2EEClientRefused {
		t.Fatalf("%v, want the refusal", err)
	}
}

// slowAckSession delivers a write (the peer echoes it: echoed) before the
// write returns, which waits for the session's end (Reset), as a link
// write may return a moment after its bytes went out.
type slowAckSession struct {
	echoed, reset chan struct{}
	resetOnce     sync.Once
	read          bool
}

func (s *slowAckSession) Write(p []byte) (int, error) {
	close(s.echoed)
	<-s.reset
	return len(p), nil
}
func (s *slowAckSession) Read(p []byte) (int, error) {
	if !s.read {
		<-s.echoed
		s.read = true
		return copy(p, "echo"), nil
	}
	<-s.reset
	return 0, errors.New("session reset")
}
func (s *slowAckSession) Close() error          { return nil }
func (s *slowAckSession) CloseWrite() error     { return nil }
func (s *slowAckSession) Reset() error          { s.resetOnce.Do(func() { close(s.reset) }); return nil }
func (s *slowAckSession) Done() <-chan struct{} { return nil }

// TestPumpCountsAWriteThatReturnsAfterTheEnd: the
// echo of a write is read, then the session is reset (pipe at
// SIGHUP) while that write has not returned yet; sent still counts it
// (connect conformance TestNF1ProxyCommand read bytes_out 0 on the box).
func TestPumpCountsAWriteThatReturnsAfterTheEnd(t *testing.T) {
	t.Parallel()
	for range 200 { // the write returns as Pump ends: a race each round
		s := &slowAckSession{echoed: make(chan struct{}), reset: make(chan struct{})}
		in := &gatedReader{data: "hello", release: make(chan struct{})}
		sent, received, _ := Pump(s, in, &resetAfterEcho{s: s}, func() {})
		close(in.release)
		if sent != 5 || received != 4 {
			t.Fatalf("sent %d received %d, want sent 5 received 4", sent, received)
		}
	}
}

// resetAfterEcho resets the session once the echo reached the local side.
type resetAfterEcho struct{ s *slowAckSession }

func (w *resetAfterEcho) Write(p []byte) (int, error) { _ = w.s.Reset(); return len(p), nil }

// TestExecPumpEndsAtTheExitStatus: an exec service's
// session ends once its exit status arrived (a session_timeout's among
// them), while the local input stays open and the session's Done never
// fires: the client exits with the service, not at its input's end.
func TestExecPumpEndsAtTheExitStatus(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		go func() {
			w, _ := catproto.NewExecWriter(b)
			_, _ = w.Write([]byte("out"))
			_ = w.End(catproto.Exit{Status: -1, Reason: "timeout"})
			_ = b.Close()
		}()
		var out bytes.Buffer
		dec := &catproto.Decoder{Out: &out}
		done := make(chan error, 1)
		in, inw := io.Pipe() // the local input: open until the test's end
		t.Cleanup(func() { _ = inw.Close() })
		go func() {
			_, _, err := execPump(pipeSession{a, make(chan struct{})}, in, dec, func() {})
			done <- err
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		select {
		case err := <-done:
			if x := dec.Exit(); err != nil || x == nil || x.Reason != "timeout" || out.String() != "out" {
				t.Fatalf("err %v exit %+v out %q", err, x, out.String())
			}
		case <-ctx.Done():
			t.Fatal("the session did not end at the exit status while the input stayed open")
		}
	})
}

// TestExecExitSaysCut: an exec service that stopped its command because
// the session's input was cut says so (reason cut): exit 11, never 0,
// with what happened and the next step.
func TestExecExitSaysCut(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	o := SessionOptions{Events: &Events{W: &buf}}
	code := execExit(o, catproto.Exit{Status: -1, Reason: "cut"})
	if code != ExitCodes[CodeRemoteFailed] || !strings.Contains(buf.String(), "cut before the command had its whole input") || !strings.Contains(buf.String(), "run it again") {
		t.Fatalf("exit %d, events %s", code, buf.String())
	}
}

// TestExecExitSaysMaxSessions: a session refused past
// max_sessions exits 11 with a reason, not 0.
func TestExecExitSaysMaxSessions(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	o := SessionOptions{Events: &Events{W: &buf}}
	if code := execExit(o, catproto.Exit{Status: -1, Reason: "max_sessions"}); code != ExitCodes[CodeRemoteFailed] || !strings.Contains(buf.String(), "max_sessions") {
		t.Fatalf("exit %d, events %s", code, buf.String())
	}
}
