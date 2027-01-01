// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// nextFrame is the next frame the relay queued for the agent that match
// takes. It blocks until one comes: in a synctest bubble a relay that
// sends none is the bubble's deadlock; on real sockets, go test's timeout.
func nextFrame(t *testing.T, a *tcpAgentStream, what string, match func(*pb.TCPData) bool) *pb.TCPData {
	t.Helper()
	for f := range a.SendCh {
		if match(f) {
			return f
		}
	}
	t.Fatalf("the relay sent no %s", what)
	return nil
}

func isHalf(f *pb.TCPData) bool { return f.GetClose() && f.GetHalf() }

// lateResetConn is a visitor's connection whose abort (resetConn) lands
// late, as on a loaded machine: whatever else the relay does to the
// connection first reaches the client first.
type lateResetConn struct{ *net.TCPConn }

func (c lateResetConn) Reset() error {
	time.Sleep(50 * time.Millisecond) //realclock: kernel behaviour: the relay's other writes reach the client's real socket before the RST
	_ = c.SetLinger(0)
	return c.Close()
}

// endpointSession serves a visitor's TCP connection on a with
// handleLocalConn (the agent played by the test through a.SendCh and
// Dispatch; its abort lands late: lateResetConn); the client writes "tail"
// and, when half, half-closes. It returns the client's connection and the
// session's id once its "tail" (and half close) was sent.
func endpointSession(t *testing.T, a *tcpAgentStream) (net.Conn, string) {
	t.Helper()
	return endpointSessionHalf(t, a, true)
}

func endpointSessionHalf(t *testing.T, a *tcpAgentStream, half bool) (net.Conn, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	sc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		lc := lateResetConn{sc.(*net.TCPConn)}
		_ = d.handleLocalConn(lc, TCPEndpoint{AgentID: "agent"}, a)
		_ = lc.Close()
	}()
	t.Cleanup(func() { a.CloseAll(); <-done })
	sid := nextFrame(t, a, "open", (*pb.TCPData).GetOpen).GetSessionId()
	if _, err := c.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if !half {
		nextFrame(t, a, "tail", func(f *pb.TCPData) bool { return len(f.GetData()) > 0 })
		return c, sid
	}
	_ = c.(*net.TCPConn).CloseWrite()
	nextFrame(t, a, "half close", isHalf)
	return c, sid
}

// clientEnd is how the client's read side ends within d: nil while it has
// not, else the read's error (io.EOF for a clean end).
func clientEnd(c net.Conn, d time.Duration) error {
	_ = stalltest.SetReadDeadline(c, d)
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return nil
	}
	if err == nil {
		return io.EOF
	}
	return err
}

// TestTCPTunnelEndAckStreamLossResetsHalfClosedClient: a client that
// half-closed and whose agent's half close crossed its own (the relay has
// both, the agent has not yet acked the client's) must not get a clean
// end: its tail may still be on the way. Once the stream ends there it is
// reset (spec/README.md finding 2, no-hold); an in-process
// reader gets errTCPSessionLost. Before, both halves ended the session at
// once: the client read EOF.
func TestTCPTunnelEndAckStreamLossResetsHalfClosedClient(t *testing.T) {
	t.Parallel()
	t.Run("endpoint", func(t *testing.T) {
		a := NewTCPAgentStream()
		c, sid := endpointSession(t, a)
		a.Dispatch(&pb.TCPData{SessionId: sid, Close: true, Half: true}) // crossed the client's
		if f := nextFrame(t, a, "ack", func(f *pb.TCPData) bool { return f.GetSessionId() == dataplane.EndAckSID }); string(f.GetData()) != sid {
			t.Fatalf("ack of %q, want %q", f.GetData(), sid)
		}
		if err := clientEnd(c, 100*time.Millisecond); err != nil {
			t.Fatalf("the client's read ended before its half close was acked: %v", err)
		}
		a.CloseAll() // the stream ended
		if err := clientEnd(c, 10*time.Second); err == nil || err == io.EOF {
			t.Fatalf("the client's read after the stream ended: %v, want a reset", err)
		}
	})
	// Neither side closed: the loss is the client's only end, though the
	// relay's writer returns before the abort (its removeSession waits for
	// CloseAll's).
	t.Run("endpoint-open", func(t *testing.T) {
		a := NewTCPAgentStream()
		c, _ := endpointSessionHalf(t, a, false)
		a.CloseAll()
		if err := clientEnd(c, 10*time.Second); err == nil || err == io.EOF {
			t.Fatalf("the client's read after the stream ended: %v, want a reset", err)
		}
	})
	t.Run("in-process", func(t *testing.T) {
		a := NewTCPAgentStream()
		c := inProcSession(t, a)
		a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Half: true})
		a.CloseAll()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, errTCPSessionLost) {
			t.Fatalf("read after the stream ended: %v, want errTCPSessionLost", err)
		}
	})
}

// inProcSession is an in-process session "s" on a whose conn wrote "tail"
// and half-closed.
func inProcSession(t *testing.T, a *tcpAgentStream) *inProcConn {
	t.Helper()
	sess := newTCPSession()
	a.addSession("s", sess)
	a.openCredit("s", sess)
	c := &inProcConn{agentStream: a, sessionID: "s", sess: sess, cleanupFn: func() { a.removeSession("s"); sess.markClosed() }}
	if _, err := c.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	nextFrame(t, a, "half close", isHalf)
	return c
}

// TestTCPTunnelEndAckEndsCleanOnceAcked: with the ack the session ends
// cleanly: the client reads EOF, an in-process reader io.EOF.
func TestTCPTunnelEndAckEndsCleanOnceAcked(t *testing.T) {
	t.Parallel()
	t.Run("endpoint", func(t *testing.T) {
		a := NewTCPAgentStream()
		c, sid := endpointSession(t, a)
		a.Dispatch(&pb.TCPData{SessionId: sid, Close: true, Half: true})
		a.recvAck(dataplane.EndAckFrame(sid))
		if err := clientEnd(c, 10*time.Second); err != io.EOF {
			t.Fatalf("the client's read: %v, want EOF", err)
		}
	})
	t.Run("in-process", func(t *testing.T) {
		a := NewTCPAgentStream()
		c := inProcSession(t, a)
		a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Half: true})
		a.recvAck(dataplane.EndAckFrame("s"))
		a.CloseAll()
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("read: %v, want io.EOF", err)
		}
	})
}

// TestTCPTunnelEndAckAgentAbortResetsClient: the agent's whole close with
// the abort flag (its target's read error, a stall reset, a refused open)
// before its half close is an abort:
// the client is reset and an in-process reader gets errTCPSessionAborted,
// never the clean end that would make a cut stream look whole
// (spec/README.md finding 15, abort-as-eof). The bytes sent before it are
// still delivered.
func TestTCPTunnelEndAckAgentAbortResetsClient(t *testing.T) {
	t.Parallel()
	t.Run("endpoint", func(t *testing.T) {
		a := NewTCPAgentStream()
		c, sid := endpointSessionHalf(t, a, false)
		a.Dispatch(&pb.TCPData{SessionId: sid, Data: []byte("head")})
		a.Dispatch(&pb.TCPData{SessionId: sid, Close: true, Abort: true})
		_ = stalltest.SetReadDeadline(c, 10*time.Second)
		got := make([]byte, 4)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "head" {
			t.Fatalf("read %q, %v; want the bytes before the abort", got, err)
		}
		if err := clientEnd(c, 10*time.Second); err == nil || err == io.EOF {
			t.Fatalf("the client's read after the agent's abort: %v, want a reset", err)
		}
	})
	t.Run("in-process", func(t *testing.T) {
		a := NewTCPAgentStream()
		sess := newTCPSession()
		a.addSession("s", sess)
		a.openCredit("s", sess)
		c := &inProcConn{agentStream: a, sessionID: "s", sess: sess, cleanupFn: func() { a.removeSession("s"); sess.markClosed() }}
		a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Abort: true})
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, errTCPSessionAborted) {
			t.Fatalf("read after the agent's abort: %v, want errTCPSessionAborted", err)
		}
	})
}

// TestTCPTunnelAgentWholeCloseEndsClientCleanly: the agent's whole close
// without the abort flag and without its half close first (sessionConn's
// Close) ends a client's connection with a FIN after every byte before
// it, never a reset (spec/AgentLink.tla CleanEnd).
func TestTCPTunnelAgentWholeCloseEndsClientCleanly(t *testing.T) {
	t.Parallel()
	a := NewTCPAgentStream()
	c, sid := endpointSessionHalf(t, a, false)
	a.Dispatch(&pb.TCPData{SessionId: sid, Data: []byte("head")})
	a.Dispatch(&pb.TCPData{SessionId: sid, Close: true})
	_ = stalltest.SetReadDeadline(c, 10*time.Second)
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "head" {
		t.Fatalf("read %q, %v; want every byte, then EOF", got, err)
	}
}

// TestTCPTunnelEndAckRepeatedHalfCloseAcksOnce: an agent that repeats a
// session's half close while it keeps its stream open but stops reading
// gets one ack: before, each repeat started a goroutine waiting for the
// outbox until the stream ended.
func TestTCPTunnelEndAckRepeatedHalfCloseAcksOnce(t *testing.T) {
	//serial: it counts the process's goroutines
	a := NewTCPAgentStream()
	inProcSession(t, a)
	t.Cleanup(a.CloseAll)
	before := runtime.NumGoroutine()
	for range 1000 {
		a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Half: true})
	}
	if n := runtime.NumGoroutine() - before; n > 10 {
		t.Fatalf("%d goroutines after 1000 repeated half closes, want at most one ack's", n)
	}
}

// A client whose connection resets ends its session with the relay's
// abort (TCPData.abort), never a plain close: the agent then resets its
// target instead of a FIN (spec/README.md finding 15, AbortTyped, mutant
// relay-abort-as-eof).
func TestTCPTunnelClientResetAbortsAgentSession(t *testing.T) {
	t.Parallel()
	a := NewTCPAgentStream()
	c, sid := endpointSessionHalf(t, a, false)
	_ = c.(*net.TCPConn).SetLinger(0)
	_ = c.Close() // an RST
	f := nextFrame(t, a, "close", (*pb.TCPData).GetClose)
	if f.GetSessionId() != sid || f.GetHalf() || !f.GetAbort() {
		t.Fatalf("the relay's close after its client's reset: %v, want a whole close with abort", f)
	}
}

// A client's reset reaches the agent's target as a reset, never a FIN, on
// every transport a session takes: the agent link over TCP and QUIC, data
// connections and the frame streams (spec/README.md finding 15, AgentLink
// AbortTyped; link GEnds on the link transports).
func TestTCPTunnelClientResetResetsTargetEndToEnd(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ag   harnessAgent
	}{{"link-tcp", agentCurrent}, {"link-quic", agentQUIC}, {"data-conns", agentNoLink}} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			got, ended := make(chan struct{}), make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					ended <- err
					return
				}
				defer c.Close()
				if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
					ended <- err
					return
				}
				close(got)
				_, err = io.Copy(io.Discard, c)
				ended <- err
			}()
			h := startTunnelHarnessWith(t, ln.Addr().String(), nil, "", 0, relayCurrent, tc.ag)
			c := h.Dial(t)
			if _, err := c.Write([]byte("hi")); err != nil {
				t.Fatal(err)
			}
			select {
			case <-got:
			case err := <-ended:
				t.Fatalf("target: %v before the bytes", err)
			case <-stalltest.After(10 * time.Second): //realclock: real-socket smoke: the tcprig harness runs over loopback TCP, TLS, gRPC and QUIC
				t.Fatal("the target got no bytes")
			}
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close() // an RST
			select {
			case err := <-ended:
				if err == nil || errors.Is(err, io.EOF) {
					t.Fatalf("the target's read ended with %v after the client's reset, want a reset", err)
				}
			case <-stalltest.After(10 * time.Second): //realclock: real-socket smoke: the tcprig harness runs over loopback TCP, TLS, gRPC and QUIC
				t.Fatal("the target's connection did not end after the client's reset")
			}
		})
	}
}

// TestTCPTunnelEndAckWaitStartsOnceHalfCloseSent: the wait for the agent's
// ack of the client's half close (awaitAck) starts only once that half
// close is in the outbox (spec/AgentLink.tla AwaitAck after CloseWrite).
// Before, an agent's half close received while closeWrite still waited
// for a full outbox started it: its count and idle bound ran for a close
// not sent yet (a recorded trace the spec rejected: AwaitAck, then
// CloseWrite).
func TestTCPTunnelEndAckWaitStartsOnceHalfCloseSent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := NewTCPAgentStream()
		defer close(a.Done) // the stream's end: every wait returns
		sess := newTCPSession()
		sess.abort = func() {} // a visitor's session: it waits for the ack
		a.addSession("s", sess)
		a.openCredit("s", sess)
		for len(a.SendCh) < cap(a.SendCh) {
			a.SendCh <- &pb.TCPData{SessionId: "_fill"}
		}
		go a.closeWrite("s", sess)
		synctest.Wait() // closeWrite waits for the full outbox
		a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Half: true})
		synctest.Wait()
		if sess.ackWait.Load() {
			t.Fatal("awaitAck started before the client's half close was sent")
		}
		nextFrame(t, a, "half close", isHalf)
		synctest.Wait()
		if !sess.ackWait.Load() {
			t.Fatal("awaitAck did not start once the client's half close was sent")
		}
	})
}
