// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/xfer"
)

// A relayed share whose first QUIC dial failed runs on TCP, at a fraction of
// the line where it loses packets. Each side brings its own leg back to QUIC
// while the share runs, and neither needs the other to know: once a new
// session would ride QUIC there (the receiver: nfnet's QUICAgain; the
// sender: its agent's link has a QUIC connection), it ends one session that
// is still on TCP, and the receiver opens the next in its place, for the
// chunks the ended one did not write (send spec/Stripe.tla Close, Die: every
// chunk once, in place; relay spec/RelayLeg.tla Back). Once that session
// carried data the others on TCP end too, all at once: the sessions of a
// share have one window at the relay between them, which those on TCP keep
// full, so a share whose sessions moved one after another stayed at TCP's
// pace until the last had. A new leg that carries nothing costs one session,
// not the share's, and movesLost of those end the tries.
//
// The sender ends a session only once the receiver asked for chunks on it (a
// receive whose first session ends before that is over) and where it still
// has bytes to write, so the receiver cannot be committing on it. The
// receiver's are xfer's to end (xfer.Receiving.Moves), which never commits
// on one it closed. A session on a direct path stays.

// moveWait bounds the wait for the session that takes the first moved one's
// place to carry data, and is how long its word stands for the others;
// movesLost is how many of them may carry nothing.
const (
	moveWait  = 15 * time.Second
	movesLost = 5
)

// directRetry is how long a share that was direct tries no other relayed
// connection (xfer.Receiving.Beside): its sessions try the direct path
// again after 20 s (agent's directBackoff), and the end of the one that
// does is a try lost.
const directRetry = 30 * time.Second

// tcpLook is how often a receive with no session on TCP looks for one: a
// leg may fall to TCP in the middle of a share.
const tcpLook = 5 * time.Second

// legConn is a session that knows the connection to the relay it is on
// (nfnet.Conn).
type legConn interface {
	OnTCPLeg() bool
	LeaveLeg() error
}

// errLeftLeg ends a sender's session that made way for one over QUIC.
var errLeftLeg = errors.New("the session made way for one over a better connection to the relay")

// legMoves is a sender's moves: one session, then the others.
type legMoves struct {
	mu      sync.Mutex
	at      time.Time // the first one's move began, or its new session's word came; zero: none
	carries bool      // it came
	lost    int       // the first ones whose new session said nothing
}

// begin starts a session's move; false while another's new session has yet
// to carry data, and once too many did not.
func (m *legMoves) begin() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch fresh := !m.at.IsZero() && time.Since(m.at) < moveWait; {
	case fresh:
		return m.carries
	case !m.at.IsZero() && !m.carries:
		m.lost++
	}
	if m.lost >= movesLost {
		return false
	}
	m.at, m.carries = time.Now(), false
	return true
}

// forget drops the move under way: a pause ends every session, also the one
// that was to show that QUIC carries, and that is no failure of QUIC's. After
// it a session is moved first again.
func (m *legMoves) forget() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.at, m.carries = time.Time{}, false
}

// carried: a new session that is not on TCP carried data.
func (m *legMoves) carried() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.at.IsZero() {
		m.at, m.carries = time.Now(), true
	}
}

// movable is c, a session the share's sender accepted, which ends at a
// write (errLeftLeg) once it can move to QUIC (begin); c as it is when it
// knows no leg.
func (m *legMoves) movable(c net.Conn) net.Conn {
	l, ok := c.(legConn)
	if !ok {
		return c
	}
	return &movableConn{Conn: c, leg: l, m: m}
}

type movableConn struct {
	net.Conn
	leg   legConn
	m     *legMoves
	wrote atomic.Bool // a session reads and writes at once
	asked atomic.Bool // the receiver's first word after this side's came (its want)
}

// movePiece is how much one Write passes on before it looks at the leg
// again: a session on a slow line is in a Write nearly all its time.
const movePiece = 64 << 10

func (c *movableConn) Write(b []byte) (n int, err error) {
	for {
		if c.asked.Load() && c.leg.OnTCPLeg() && c.m.begin() { // bytes are left to write: the receiver waits for them
			_ = c.leg.LeaveLeg()
			return n, errLeftLeg
		}
		k, err := c.Conn.Write(b[n:min(len(b), n+movePiece)])
		n += k
		c.wrote.Store(true)
		if err != nil || n == len(b) {
			return n, err
		}
	}
}

// Read: the receiver's first word after this side's (its want, once it has
// the manifest) says that the session carries, both ways.
func (c *movableConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.wrote.Load() && !c.asked.Swap(true) && !c.leg.OnTCPLeg() {
		c.m.carried()
	}
	return n, err
}

// CloseWrite and Reset are the session's.
func (c *movableConn) CloseWrite() error {
	if hc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return nil
}

func (c *movableConn) Reset() error {
	resetSession(c.Conn)
	return nil
}

// onTCP reports whether s rides TCP to the relay.
func (s *watchedSession) onTCP() bool {
	l, ok := s.c.(legConn)
	return ok && l.OnTCPLeg()
}

// Read tells leaveTCP of the first bytes s brought, when they came over QUIC.
func (s *watchedSession) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	if n > 0 && s.carried != nil && !s.brought { // one reader at a time
		if s.brought = true; !s.onTCP() {
			select {
			case s.carried <- struct{}{}:
			default:
			}
		}
	}
	return n, err
}

// anyOnTCP reports whether a session of the receive rides TCP.
func (r *receiveSessions) anyOnTCP() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.all {
		if !s.done.Load() && s.onTCP() {
			return true
		}
	}
	return false
}

// leaveTCP brings the receiver's leg back to QUIC until ctx ends or there is
// no QUIC to be had: it asks for a move on moves (xfer.Receiving.Moves) once
// QUIC is up for the session that follows, and for the others once that one
// brought data. During a pause (p) it asks for nothing and dials nothing, and
// a move that one cut is no failure.
func (r *receiveSessions) leaveTCP(ctx context.Context, d *shareDialer, t nfnet.Target, moves chan<- func(xfer.Session) bool, p *pausing) {
	wait := func(d time.Duration, or <-chan struct{}) (came bool) {
		tm := time.NewTimer(d)
		defer tm.Stop()
		select {
		case <-tm.C:
		case <-or:
			return true
		case <-ctx.Done():
		}
		return false
	}
	move := func(most int) {
		select {
		case moves <- func(s xfer.Session) bool {
			w, ok := s.(*watchedSession)
			if !ok || most == 0 || !w.onTCP() {
				return false
			}
			most--
			return true
		}:
		case <-ctx.Done():
		}
	}
	quicAgain := func(n int) (cut bool, err error) {
		dctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer p.during(cancel)()
		err = d.quicAgain(dctx, t)
		return p.count() != n, err
	}
	for lost := 0; lost < movesLost; {
		n := p.count() // before the wait: one that begins after it is seen
		if p.wait(ctx) != nil {
			return
		}
		if !r.anyOnTCP() {
			wait(tcpLook, nil)
			continue
		}
		if cut, err := quicAgain(n); cut {
			continue
		} else if err != nil {
			return
		}
		select { // an earlier session's
		case <-r.carried:
		default:
		}
		move(1)
		if wait(moveWait, r.carried) {
			move(-1)
		} else if p.count() == n {
			lost++
		}
	}
}
