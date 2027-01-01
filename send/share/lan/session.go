// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package lan

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// The connection's bounds.
const (
	// liveness: a gap in the Wi-Fi of up to about 20 s is waited out; past
	// it the share ends on both sides and what arrived is kept.
	liveInterval = 5 * time.Second
	liveTimeout  = 15 * time.Second
	// A session's window, as a data connection's to a relay (nfnet's).
	window    = 1 << 20
	maxWindow = 16 << 20
	// closeBound bounds a session's Close on a peer that acknowledges
	// nothing, as nfnet's does (the share's end counts on it).
	closeBound = 15 * time.Second
	// drainBound bounds the connection's own end once both halves (the
	// mailbox, the sessions) are closed: each has seen its last byte
	// acknowledged or given it up by then.
	drainBound = 500 * time.Millisecond
	// maxSessions bounds the streams one side has open on a connection.
	maxSessions = 32
)

var liveness = link.Liveness{Interval: liveInterval, Timeout: liveTimeout}

// drain ends n: cleanly within drainBound, else cut.
func drain(n *quiclink.Node) {
	ctx, cancel := context.WithTimeout(context.Background(), drainBound)
	defer cancel()
	_ = n.Drain(ctx)
}

// halves runs end once both the mailbox and the sessions are closed.
type halves struct {
	box, data half
	left      atomic.Int32
	end       func()
}

// half is one of them. A second closer waits for the first on a channel, not
// a lock, so that a test's bubble goes on.
type half struct {
	closing atomic.Bool
	closed  chan struct{} // newMailbox's
}

func (h *halves) one(o *half) {
	if o.closing.Swap(true) {
		<-o.closed
		return
	}
	defer close(o.closed)
	if h.left.Add(1) == 2 {
		h.end()
	}
}

// Mailbox is one side's end of the share's mailbox: what
// anonshare.HTTPMailbox is at a relay.
type Mailbox struct {
	up     chan struct{} // closed once s is set: the sender's, at the claim
	s      peerlink.Session
	peer   anonshare.Wire
	frames chan anonshare.Frame
	err    error         // why frames closed
	over   chan struct{} // closed by Close
	why    error         // Recv's error from then on, set before over closes
	once   sync.Once
	wmu    chan struct{}
	h      *halves
}

func newMailbox(h *halves) *Mailbox {
	h.box.closed, h.data.closed = make(chan struct{}), make(chan struct{})
	return &Mailbox{up: make(chan struct{}), frames: make(chan anonshare.Frame, 16), over: make(chan struct{}), wmu: make(chan struct{}, 1), h: h}
}

// start gives the mailbox its stream, whose first frame was read already
// (nil: none was).
func (m *Mailbox) start(s peerlink.Session, first *anonshare.Frame) {
	m.s = s
	close(m.up) // before the first frame is read: its answer goes to s, or Send drops it
	if first != nil {
		m.frames <- *first
	}
	select {
	case <-m.over: // closed meanwhile
		_ = s.Close()
	default:
	}
	go m.read()
}

func (m *Mailbox) read() {
	defer close(m.frames)
	closed := false
	for {
		f, err := anonshare.ReadFrame(m.s)
		switch {
		case err != nil && closed: // the end behind the peer's CLOSE
			m.err = errClosed
			return
		case errors.Is(err, anonshare.ErrFrame):
			m.err = err
			return
		case err != nil:
			m.err = ErrGone
			return
		case f.Kind == anonshare.FrameEnd: // only before the pairing: the code is spent
			m.err = anonshare.ErrUsedOrWrong
			return
		}
		closed = closed || f.Kind == anonshare.FrameClose
		select {
		case m.frames <- f:
		case <-m.over:
			return
		}
	}
}

// Recv is anonshare.Mailbox's: the sender's waits for the claim first.
func (m *Mailbox) Recv(ctx context.Context) (anonshare.Frame, error) {
	select {
	case f, ok := <-m.frames:
		if !ok {
			return anonshare.Frame{}, m.err
		}
		return f, nil
	case <-m.over:
		return anonshare.Frame{}, m.why
	case <-ctx.Done():
		return anonshare.Frame{}, ctx.Err()
	}
}

// Send is anonshare.Mailbox's. Before the claim there is nobody to send to.
func (m *Mailbox) Send(ctx context.Context, f anonshare.Frame) error {
	select {
	case <-m.up:
	default:
		return nil
	}
	select {
	case m.wmu <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-m.wmu }()
	var b bytes.Buffer
	if err := anonshare.WriteFrame(&b, f); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = m.s.SetWriteDeadline(time.Unix(1, 0)) })
	_, err := m.s.Write(b.Bytes())
	if !stop() && err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return ErrGone
	}
	return nil
}

// BindAhead is nothing: the address is served on the claimer's connection
// alone, and no relay is to know it.
func (m *Mailbox) BindAhead(context.Context, [capaddr.RIDSize]byte, []byte) error { return nil }

// OpenerWire is the sender's range of pairing versions (its CLAIMED).
func (m *Mailbox) OpenerWire() anonshare.Wire { return m.peer }

// Heard is never: there is no relay whose words tell this device's network
// from the other device's.
func (m *Mailbox) Heard() time.Time { return time.Time{} }

// Report is nothing: no relay is told of a local share.
func (m *Mailbox) Report(context.Context, anonshare.Report) error { return nil }

// CloseSend ends this side's sending and returns once the other side read
// everything.
func (m *Mailbox) CloseSend() error {
	select {
	case <-m.up:
	default:
		return nil
	}
	return m.s.(interface{ CloseWriteSync() error }).CloseWriteSync()
}

// errClosed is this side's own Close, or the end behind the peer's CLOSE: no
// net.Error, which a share reads as its connection lost.
var errClosed = errors.New("the share is closed")

// Close ends the mailbox at once.
func (m *Mailbox) Close() error { return m.closeWith(errClosed) }

func (m *Mailbox) closeWith(why error) error {
	m.once.Do(func() {
		m.why = why
		close(m.over)
		select {
		case <-m.up:
			_ = m.s.Close()
		default:
		}
	})
	m.h.one(&m.h.box)
	return nil
}

// Conn is one nf1 session of the share, ended as nfnet's sessions are: its
// Close returns once the peer took every byte and the end.
type Conn struct {
	*tlsend.Conn
	reading chan struct{} // one slot: a Read under way
	writing atomic.Int32  // Writes under way
	closed  atomic.Bool   // Close began
}

func newConn(bind func(*tls.Conn) *tlsend.Conn, c net.Conn) *Conn {
	return &Conn{Conn: bind(c.(*tls.Conn)), reading: make(chan struct{}, 1)}
}

func (c *Conn) Read(p []byte) (int, error) {
	c.reading <- struct{}{}
	defer func() { <-c.reading }()
	return c.Conn.Read(p)
}

func (c *Conn) Write(p []byte) (int, error) {
	c.writing.Add(1)
	defer c.writing.Add(-1)
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

// Close ends the session cleanly, or resets it when the peer acknowledged
// nothing for closeBound. Beside a Write under way it resets at once: that
// Write may wait for a peer that reads no more, crypto/tls would have the
// clean end wait for it, and what it cut is no clean end.
func (c *Conn) Close() error {
	c.closed.Store(true)
	if c.writing.Load() > 0 {
		return c.Reset()
	}
	took := make(chan struct{})
	go func() { // the peer's own end, which its Close waits for this side to take
		defer close(took)
		select {
		case c.reading <- struct{}{}:
			defer func() { <-c.reading }()
			c.TakeEnd()
		default: // a Read under way takes it
		}
	}()
	t := time.AfterFunc(closeBound, func() { _ = c.Reset() })
	err := c.CloseWriteSync()
	t.Stop()
	if e := c.Conn.Close(); err == nil {
		err = e
	}
	<-took
	return err
}
