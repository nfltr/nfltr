// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/client/internal/bytequeue"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// sessionConn is an E2EE session's end of the tunnel as a net.Conn, the
// one the agent terminates TLS on: Read takes the relay's bytes straight
// from the session queue and Write sends them as frames. A net.Pipe plus a
// goroutine pumping each direction cost two goroutine wake-ups per request
// and per response on the agent, the process that limits the vhost path.
type sessionConn struct {
	t    *tcpTunnel
	id   string
	q    *bytequeue.Queue
	rest []byte      // unread tail of the last slice taken from q
	held *unadmitted // while its client is not admitted; nil: a session that admits none

	closed atomic.Bool
	half   atomic.Bool // CloseWrite: no more writes, reads go on
	once   sync.Once

	// Read deadline: http.Server sets one in the past to stop its
	// background read once a handler finishes.
	expired  atomic.Bool
	mu       sync.Mutex
	timer    *time.Timer
	deadline uint64 // generation: a stale timer must not expire a newer deadline
}

func newSessionConn(t *tcpTunnel, id string, q *bytequeue.Queue) *sessionConn {
	return &sessionConn{t: t, id: id, q: q}
}

func (c *sessionConn) Read(b []byte) (int, error) {
	if len(c.rest) == 0 {
		data, ok := c.q.PopUnless(&c.expired)
		if !ok {
			if c.expired.Load() {
				return 0, os.ErrDeadlineExceeded
			}
			return 0, io.EOF
		}
		c.held.read(len(data))
		c.rest = data
	}
	n := copy(b, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

// Write sends b to the relay as one frame (a copy: the caller reuses b).
func (c *sessionConn) Write(b []byte) (int, error) {
	if c.closed.Load() || c.half.Load() {
		return 0, io.ErrClosedPipe
	}
	if err := c.t.send(&pb.TCPData{SessionId: c.id, Data: append([]byte(nil), b...)}); err != nil {
		return 0, err
	}
	return len(b), nil
}

// CloseWrite is the half close (TCPData.half): the relay's peer reads EOF
// after every byte written before it, and its bytes keep coming to Read
// (a target that half-closed, passed on by Join, ends only this direction).
func (c *sessionConn) CloseWrite() error {
	if c.closed.Load() || c.half.Swap(true) {
		return nil
	}
	return c.t.send(&pb.TCPData{SessionId: c.id, Close: true, Half: true})
}

// Close ends the session cleanly: the relay's peer reads every byte
// written before it, then EOF. A pending Read returns, a pending
// read-deadline timer stops (it would keep the session reachable until it
// fired).
func (c *sessionConn) Close() error {
	c.end(false, 0)
	return nil
}

// Reset ends the session as failed (TCPData.abort): the relay's peer gets a
// reset, never a clean end (tlsend's Reset of a session it cut).
func (c *sessionConn) Reset() error {
	c.end(true, 0)
	return nil
}

// AbortWith is Reset with a's reason (TCPData.abort_reason).
func (c *sessionConn) AbortWith(a *link.Abort) error {
	reason, _ := dataplane.AbortReason(a)
	if a == leftLegAbort && !c.closed.Load() {
		c.t.left.Store(c.id, struct{}{})
	}
	c.end(true, reason)
	return nil
}

func (c *sessionConn) end(abort bool, reason relayv1.ErrorReason) {
	if c.finish() {
		_ = c.t.send(&pb.TCPData{SessionId: c.id, Close: true, Abort: abort, AbortReason: int32(reason)})
	}
}

// finish ends the session here, without a word to the relay: false when it
// had ended already.
func (c *sessionConn) finish() (first bool) {
	c.once.Do(func() {
		first = true
		c.closed.Store(true)
		c.mu.Lock()
		c.stopTimerLocked()
		c.mu.Unlock()
		c.t.closeSession(c.id, c.q)
		c.t.unmark(c.q)
	})
	return first
}

func (c *sessionConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopTimerLocked()
	switch {
	case c.closed.Load(): // no timer for a closed session
	case t.IsZero():
		c.expired.Store(false)
	case !t.After(time.Now()):
		c.expired.Store(true)
		c.q.Wake()
	default:
		c.expired.Store(false)
		gen := c.deadline
		c.timer = time.AfterFunc(time.Until(t), func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.deadline == gen {
				c.expired.Store(true)
				c.q.Wake()
			}
		})
	}
	return nil
}

// stopTimerLocked retires the current deadline's timer (c.mu held).
func (c *sessionConn) stopTimerLocked() {
	c.deadline++
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}

func (c *sessionConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

// SetWriteDeadline is a no-op: a Write waits only for the stream's send
// queue, and fails once the stream is gone.
func (c *sessionConn) SetWriteDeadline(time.Time) error { return nil }

// pipeAddr matches net.Pipe's address, which the reverse proxy saw before:
// not host:port, so no X-Forwarded-For from the tunnel itself.
type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

func (c *sessionConn) LocalAddr() net.Addr  { return pipeAddr{} }
func (c *sessionConn) RemoteAddr() net.Addr { return pipeAddr{} }
