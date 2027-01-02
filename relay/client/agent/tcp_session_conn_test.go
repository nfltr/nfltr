// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/internal/bytequeue"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
)

// sessionConn stands in for net.Pipe under the agent's E2EE TLS server, so
// it must keep the conn semantics http.Server relies on: a read deadline in
// the past stops a blocked Read (http.Server's background read after each
// handler), a cleared deadline lets reads continue, and a close from the
// relay ends reads after the queued bytes.
func TestSessionConnReadDeadlineAndClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tt := &tcpTunnel{
			logger:   slog.New(slog.DiscardHandler),
			sendCh:   make(chan *pb.TCPData, 8),
			stop:     make(chan struct{}),
			sendDone: make(chan struct{}),
			sessions: map[string]*bytequeue.Queue{},
		}
		q := tt.openSession("s1")
		c := newSessionConn(tt, "s1", q)

		read := make(chan error, 1)
		go func() {
			_, err := c.Read(make([]byte, 8))
			read <- err
		}()
		synctest.Wait() // Read blocked
		_ = c.SetReadDeadline(time.Now().Add(-time.Second))
		select {
		case err := <-read:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("Read after past deadline = %v, want ErrDeadlineExceeded", err)
			}
		case <-bubbleAfter(2 * time.Second):
			t.Fatal("a past read deadline did not stop a blocked Read")
		}

		_ = c.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		if _, err := c.Read(make([]byte, 8)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read past a future deadline = %v", err)
		}

		_ = c.SetReadDeadline(time.Time{})
		q.Push([]byte("hello"))
		tt.closeSession("s1", q) // the relay closed: queued bytes first, then EOF
		b := make([]byte, 8)
		if n, err := c.Read(b); err != nil || string(b[:n]) != "hello" {
			t.Fatalf("Read = %q, %v", b[:n], err)
		}
		if _, err := c.Read(b); err != io.EOF {
			t.Fatalf("Read after the relay's close = %v, want EOF", err)
		}

		if n, err := c.Write([]byte("resp")); err != nil || n != 4 {
			t.Fatalf("Write = %d, %v", n, err)
		}
		if f := <-tt.sendCh; f.GetSessionId() != "s1" || string(f.GetData()) != "resp" {
			t.Fatalf("frame = %v", f)
		}
		_ = c.Close()
		if f := <-tt.sendCh; !f.GetClose() {
			t.Fatalf("Close sent %v, want a close frame", f)
		}
		if _, err := c.Write([]byte("x")); err == nil {
			t.Fatal("Write after Close must fail")
		}
	})
}

// Close stops a pending read-deadline timer, and a deadline set after Close
// arms none: http.Server's keep-alive deadline (up to IdleTimeout) otherwise
// kept the closed session and its queue reachable until it fired.
func TestSessionConnCloseStopsDeadlineTimer(t *testing.T) {
	t.Parallel()
	tt := &tcpTunnel{
		logger:   slog.New(slog.DiscardHandler),
		sendCh:   make(chan *pb.TCPData, 8),
		stop:     make(chan struct{}),
		sendDone: make(chan struct{}),
		sessions: map[string]*bytequeue.Queue{},
	}
	c := newSessionConn(tt, "s1", tt.openSession("s1"))
	_ = stalltest.SetReadDeadline(c, time.Hour)
	_ = c.Close()
	c.mu.Lock()
	armed := c.timer != nil
	c.mu.Unlock()
	if armed {
		t.Fatal("Close left the read-deadline timer armed")
	}
	_ = stalltest.SetReadDeadline(c, time.Hour)
	c.mu.Lock()
	armed = c.timer != nil
	c.mu.Unlock()
	if armed {
		t.Fatal("a deadline set after Close armed a timer")
	}
}

// A target that half-closes ends only the agent -> relay direction of
// its session (sessionConn.CloseWrite: TCPData.half): the relay's peer
// keeps sending and its bytes reach the target; the session's end then is
// a clean close (no TCPData.abort). Before, sessionConn had no CloseWrite:
// Join ended the session whole at the target's half close, which cut the
// peer's later bytes and reached the relay as an abort.
func TestSessionConnTargetHalfCloseKeepsPeerBytes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tt := &tcpTunnel{
			logger:   slog.New(slog.DiscardHandler),
			sendCh:   make(chan *pb.TCPData, 16),
			stop:     make(chan struct{}),
			sendDone: make(chan struct{}),
			sessions: map[string]*bytequeue.Queue{},
		}
		q := tt.openSession("s1")
		c := newSessionConn(tt, "s1", q)
		target, app := memPipe(t)
		joined := make(chan struct{})
		go func() { defer close(joined); _ = peerlink.Join(c, target) }()

		if _, err := app.Write([]byte("reply")); err != nil {
			t.Fatal(err)
		}
		_ = app.CloseWrite() // the target is done sending, still reading
		synctest.Wait()
		q.Push([]byte("more")) // the relay's peer keeps sending
		got := make([]byte, 4)
		if _, err := io.ReadFull(app, got); err != nil || string(got) != "more" {
			t.Fatalf("target read %q, %v after its half close; want the peer's bytes", got, err)
		}
		tt.closeSession("s1", q) // the relay's close
		if b, err := io.ReadAll(app); err != nil || len(b) != 0 {
			t.Fatalf("target read %q, %v at the relay's close; want EOF", b, err)
		}
		_ = app.Close()
		<-joined

		var frames []*pb.TCPData
		for len(tt.sendCh) > 0 {
			frames = append(frames, <-tt.sendCh)
		}
		var data []byte
		half := -1
		for i, f := range frames {
			switch {
			case f.GetClose() && f.GetHalf():
				half = i
			case f.GetClose():
				if half < 0 || f.GetAbort() {
					t.Fatalf("frames %v: want the half close, then a close without abort", frames)
				}
			default:
				data = append(data, f.GetData()...)
			}
		}
		if half < 0 || string(data) != "reply" {
			t.Fatalf("frames %v: want %q, then a half close", frames, "reply")
		}
	})
}

// sessionConn's Reset (tlsend's cut of a session) is an abort
// (TCPData.abort): the relay resets its peer instead of a clean end.
func TestSessionConnResetIsAbort(t *testing.T) {
	t.Parallel()
	tt := &tcpTunnel{
		logger:   slog.New(slog.DiscardHandler),
		sendCh:   make(chan *pb.TCPData, 8),
		stop:     make(chan struct{}),
		sendDone: make(chan struct{}),
		sessions: map[string]*bytequeue.Queue{},
	}
	c := newSessionConn(tt, "s1", tt.openSession("s1"))
	_ = c.Reset()
	_ = c.Close()
	if f := <-tt.sendCh; !f.GetClose() || f.GetHalf() || !f.GetAbort() {
		t.Fatalf("Reset sent %v, want a whole close with abort", f)
	}
	r := newSessionConn(tt, "s2", tt.openSession("s2"))
	_ = (&peekConn{Conn: r}).AbortWith(revokedAbort) // as on a service with direct paths
	if f := <-tt.sendCh; !f.GetClose() || !f.GetAbort() || f.GetAbortReason() != int32(relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED) {
		t.Fatalf("AbortWith sent %v, want an abort with its reason", f)
	}
	if len(tt.sendCh) != 0 {
		t.Fatalf("Close after Reset sent %v, want nothing", <-tt.sendCh)
	}
}
