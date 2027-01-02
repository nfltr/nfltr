// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"sync"
	"sync/atomic"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/dgram"
)

// SessionDatagrams is the datagrams of a share's session, beside its stream
// (send/peer): the carrier that a datagram service's association has on a
// direct path (DirectSession.Datagrams), with nothing over it. The association
// falls back to the stream; here nothing does: a datagram goes on the direct
// path or not at all.
type SessionDatagrams struct {
	d      *sessionDatagrams
	client bool
	queue  chan []byte
	once   sync.Once
}

// datagramQueue bounds what waits here for the connection, whose own queue
// holds as many (quic-go's); a longer one would only make them late.
const datagramQueue = 32

func datagramsOf(d *sessionDatagrams, client bool) *SessionDatagrams {
	return &SessionDatagrams{d: d, client: client, queue: make(chan []byte, datagramQueue)}
}

// datagramPath is a session's stream on a direct path.
type datagramPath interface {
	direct() bool
	SendDatagram(p []byte) error
	datagramTurn(n int) bool
	lost() <-chan struct{}
}

// path is the direct stream the datagrams go beside now; nil: none. The
// client's is one whose agent proved itself (bound). The agent attached its
// own on the client's token: what it sends before the client checked the
// agent's is lost there.
func (s *SessionDatagrams) path() datagramPath {
	cur := s.d.c.Current()
	if r := s.d.ready.Load(); s.client && (r == nil || *r != cur) {
		return nil
	}
	if p, ok := cur.(datagramPath); ok && p.direct() {
		return p
	}
	return nil
}

// Now reports whether datagrams go now: the session is on a direct path.
func (s *SessionDatagrams) Now() bool { return s.path() != nil }

// Lost is closed once the direct path that the session is on now has died,
// though the session may not have another yet; nil: it is on none.
func (s *SessionDatagrams) Lost() <-chan struct{} {
	if p := s.path(); p != nil {
		return p.lost()
	}
	return nil
}

// Send sends p, which the caller leaves alone from then on, and never waits:
// dgram.ErrNotDirect when none go now. More than the path takes are lost, the
// oldest first.
func (s *SessionDatagrams) Send(p []byte) error {
	if !s.Now() {
		return dgram.ErrNotDirect
	}
	s.once.Do(func() { go s.send() })
	for {
		select {
		case s.queue <- p:
			return nil
		default:
		}
		select {
		case <-s.queue:
		default:
		}
	}
}

// send hands the queue to the connection, which may have it wait, until the
// session's end.
func (s *SessionDatagrams) send() {
	for {
		select {
		case <-s.d.c.Done():
			return
		case p := <-s.queue:
			if to := s.path(); to != nil && to.datagramTurn(len(p)) {
				_ = to.SendDatagram(p) // refused: lost, as on the way
			}
		}
	}
}

// OnDatagram sets the receiver of the other end's; f must not wait, and p is
// valid only during the call.
func (s *SessionDatagrams) OnDatagram(f func(p []byte)) { s.d.OnDatagram(f) }

// turns shares a direct connection between its session's stream and the
// session's datagrams. QUIC puts a datagram ahead of stream bytes in every
// packet, so a flood of them would leave a stream that has bytes to send next
// to nothing. While a write of the stream waits for the connection, the
// datagrams get as many bytes as the stream: turnBytes for each turnBytes of
// it that left. With nothing of the stream waiting they have it all.
type turns struct {
	on      atomic.Bool  // a datagram was sent: the stream's writes go in turns
	writing atomic.Int32 // writes of the stream under way
	left    atomic.Int64 // what the datagrams may still send in this turn
	ending  sync.Once
	ended   chan struct{} // closed: the stream reads no more (SessionDatagrams.Lost)
}

func newTurns() *turns { return &turns{ended: make(chan struct{})} }

func (t *turns) end() { t.ending.Do(func() { close(t.ended) }) }

// turnBytes is small beside a second of any path that carries a call, so a
// few small datagrams among a transfer's bytes never wait for a turn.
const turnBytes = 16 << 10

// write is write(p), in turns once the session sends datagrams.
func (t *turns) write(p []byte, write func([]byte) (int, error)) (n int, err error) {
	if t == nil {
		return write(p)
	}
	t.writing.Add(1)
	defer t.writing.Add(-1)
	for {
		t.left.Store(turnBytes)
		part := p[n:]
		if t.on.Load() {
			part = part[:min(len(part), turnBytes)]
		}
		k, err := write(part)
		if n += k; err != nil || n == len(p) {
			return n, err
		}
	}
}

// datagramTurn reports whether a datagram of n bytes goes now.
func (s pathStream) datagramTurn(n int) bool {
	t := s.turns
	if t == nil {
		return true
	}
	t.on.Store(true)
	return t.writing.Load() == 0 || t.left.Add(-int64(n)) >= 0
}

// lost is closed once the stream reads no more.
func (s pathStream) lost() <-chan struct{} { return s.turns.ended }

// direct reports whether the stream is one of a direct connection.
func (s pathStream) direct() bool {
	_, ok := s.Conn.(*quiclink.Session)
	return ok
}
