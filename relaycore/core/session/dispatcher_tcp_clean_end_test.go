// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/synctest"

	"github.com/nfltr/link"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestTCPTunnelAgentWholeCloseIsCleanEnd: an agent's whole close without
// the abort flag is a clean end (spec/AgentLink.tla CleanEnd): the relay's
// reader gets every byte the agent sent before it, then io.EOF, never a
// reset, also when the agent sent no half close first and the client
// half-closed before it (a request, then its reply and the end: an nf1
// pipe). Before, any whole close before the agent's half close read as
// the agent's abort, and the client's link reset could overtake the reply's
// tail (TLS close_notify) it had not read yet.
func TestTCPTunnelAgentWholeCloseIsCleanEnd(t *testing.T) {
	t.Parallel()
	reads := map[string]func(c *inProcConn) ([]byte, error){
		"Read": func(c *inProcConn) ([]byte, error) { return io.ReadAll(c) },
		"WriteTo": func(c *inProcConn) ([]byte, error) {
			var b bytes.Buffer
			_, err := c.WriteTo(&b)
			return b.Bytes(), err
		},
	}
	for name, read := range reads {
		for _, clientHalf := range []bool{false, true} {
			sub := name
			if clientHalf {
				sub += "_after_client_half_close"
			}
			t.Run(sub, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a := NewTCPAgentStream()
					sess := newTCPSession()
					a.addSession("s", sess)
					a.openCredit("s", sess)
					c := &inProcConn{agentStream: a, sessionID: "s", sess: sess, cleanupFn: func() { a.removeSession("s"); sess.markClosed() }}
					defer func() { _ = c.Close() }()
					if clientHalf {
						if _, err := c.Write([]byte("x")); err != nil {
							t.Fatal(err)
						}
						if err := c.CloseWrite(); err != nil {
							t.Fatal(err)
						}
					}
					a.Dispatch(&pb.TCPData{SessionId: "s", Data: []byte("A:x")})
					a.Dispatch(&pb.TCPData{SessionId: "s", Data: []byte("close_notify")})
					a.Dispatch(&pb.TCPData{SessionId: "s", Close: true})
					got, err := read(c)
					if err != nil || string(got) != "A:xclose_notify" {
						t.Fatalf("client half-closed %v: read %q, %v; want every byte, then EOF", clientHalf, got, err)
					}
				})
			})
		}
	}
}

// TestTCPTunnelAbortReasonBothWays: an abort's reason crosses the frame
// streams: the agent's (TCPData.abort_reason) is the reader's *link.Abort,
// and the relay's own cut of a session (inProcConn.AbortWith) is sent to
// the agent and is what this side's reader gets, never a clean end.
func TestTCPTunnelAbortReasonBothWays(t *testing.T) {
	t.Parallel()
	const reason = relayv1.ErrorReason_ERROR_REASON_ACCESS_REVOKED
	open := func() (*tcpAgentStream, *inProcConn) {
		a := NewTCPAgentStream()
		sess := newTCPSession()
		a.addSession("s", sess)
		a.openCredit("s", sess)
		return a, &inProcConn{agentStream: a, sessionID: "s", sess: sess, cleanupFn: func() { a.removeSession("s"); sess.markClosed() }}
	}
	want := func(t *testing.T, c *inProcConn, b string) {
		t.Helper()
		got, err := io.ReadAll(c)
		ab, _ := errors.AsType[*link.Abort](err)
		if r, _ := dataplane.AbortReason(ab); string(got) != b || r != reason {
			t.Fatalf("read %q, %v; want %q, then an abort for %v", got, err, b, reason)
		}
	}
	t.Run("the agent's", func(t *testing.T) {
		a, c := open()
		a.Dispatch(&pb.TCPData{SessionId: "s", Data: []byte("head")})
		a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Abort: true, AbortReason: int32(reason)})
		want(t, c, "head")
	})
	t.Run("the stream lost first", func(t *testing.T) {
		a, c := open()
		a.CloseAll()
		_ = c.AbortWith(&link.Abort{Code: dataplane.AbortCode(reason)})
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, errTCPSessionLost) {
			t.Fatalf("read %v, want errTCPSessionLost: a lost connection is not a revoke", err)
		}
	})
	t.Run("the relay's", func(t *testing.T) {
		a, c := open()
		_ = abortSession(answering(c, true), &link.Abort{Code: dataplane.AbortCode(reason), Msg: "revoked"})
		want(t, c, "")
		if f := nextFrame(t, a, "abort", func(f *pb.TCPData) bool { return f.GetClose() }); !f.GetAbort() || f.GetAbortReason() != int32(reason) {
			t.Fatalf("the agent was sent %v, want an abort with its reason", f)
		}
	})
}

// TestTCPTunnelAgentAbortFlagResets: a whole close with the abort flag
// still reaches the reader as a reset after the bytes before it
// (spec/AgentLink.tla AbortTyped).
func TestTCPTunnelAgentAbortFlagResets(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := NewTCPAgentStream()
		sess := newTCPSession()
		a.addSession("s", sess)
		a.openCredit("s", sess)
		c := &inProcConn{agentStream: a, sessionID: "s", sess: sess, cleanupFn: func() { a.removeSession("s"); sess.markClosed() }}
		defer func() { _ = c.Close() }()
		a.Dispatch(&pb.TCPData{SessionId: "s", Data: []byte("head")})
		a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Abort: true})
		got, err := io.ReadAll(c)
		if string(got) != "head" || !errors.Is(err, errTCPSessionAborted) {
			t.Fatalf("read %q, %v; want the bytes before the abort, then errTCPSessionAborted", got, err)
		}
	})
}
