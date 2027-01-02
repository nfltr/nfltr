// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/nfltr/quic-go"
)

// A UDP socket can die under a process that goes on: a phone takes the
// sockets of an app it suspended, an interface's end may fail every read
// from then on. Its quic.Transport ends with it, for good. The endpoint then
// makes another, on the same port if it can have it (the NAT's and the
// gateway's mapping stay true), and tells its owner. Sessions run over the
// relay meanwhile.

const (
	// socketWait is how long a socket that died right after the one before
	// waits for the next, twice as long each time up to socketWaitMax;
	// one that lived that long is replaced at once.
	socketWait    = time.Second
	socketWaitMax = time.Minute
)

// socketAgain is an endpoint's dead sockets' successors. Safe for
// concurrent use; open is set before the endpoint is used.
type socketAgain struct {
	// open makes a socket on port, 0 any; nil: a dead socket stays dead
	open func(port int) (net.PacketConn, error)

	mu     sync.Mutex
	pc     net.PacketConn // nil: the endpoint's first
	tr     *quic.Transport
	made   func()        // called once the endpoint is on a new socket
	ended  bool          // the endpoint closed
	closed chan struct{} // with it (nil: nobody waits)

	born time.Time     // the reader's: when the socket now was made
	wait time.Duration // ... and how long the next death waits
}

// listenUDP is a UDP socket on port, 0 any.
func listenUDP(port int) (net.PacketConn, error) {
	return quic.ListenUDP(port)
}

// socket is the endpoint's socket now.
func (e *DirectEndpoint) socket() (net.PacketConn, *quic.Transport) {
	e.again.mu.Lock()
	defer e.again.mu.Unlock()
	return e.again.now(e)
}

func (s *socketAgain) now(e *DirectEndpoint) (net.PacketConn, *quic.Transport) {
	if s.pc == nil {
		return e.pc, e.tr
	}
	return s.pc, s.tr
}

// keepSocket has made called after each new socket, and one that dies idle
// replaced too.
func (e *DirectEndpoint) keepSocket(made func()) {
	e.again.mu.Lock()
	e.again.made = made
	e.again.mu.Unlock()
	if e.again.open != nil {
		e.probes.once.Do(func() { go e.readProbes() })
	}
}

// end is the endpoint closing: no socket is made after it. It returns the
// one to close.
func (s *socketAgain) end(e *DirectEndpoint) (net.PacketConn, *quic.Transport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ended && s.closed != nil {
		close(s.closed)
	}
	s.ended = true
	return s.now(e)
}

// dead is called by the endpoint's reader when its transport ended: it
// returns once another took its place, false when none will (the endpoint
// closed, or its socket was given to it).
func (s *socketAgain) dead(e *DirectEndpoint) bool {
	s.mu.Lock()
	if s.ended || s.open == nil {
		s.mu.Unlock()
		return false
	}
	if s.closed == nil {
		s.closed = make(chan struct{})
	}
	old, oldTr := s.now(e)
	s.mu.Unlock()
	port := 0
	if ua, ok := old.LocalAddr().(*net.UDPAddr); ok {
		port = ua.Port
	}
	_ = oldTr.Close()
	_ = old.Close()
	if s.born.IsZero() || time.Since(s.born) >= socketWaitMax {
		s.wait = 0
	}
	for {
		if s.wait > 0 {
			t := time.NewTimer(s.wait)
			select {
			case <-t.C:
			case <-s.closed:
				t.Stop()
				return false
			}
		}
		s.wait = min(max(2*s.wait, socketWait), socketWaitMax)
		pc, err := s.open(port)
		if err != nil && port != 0 {
			pc, err = s.open(0)
		}
		if err != nil {
			slog.Debug("direct paths: a new udp socket", "error", err)
			continue
		}
		s.mu.Lock()
		if s.ended {
			s.mu.Unlock()
			_ = pc.Close()
			return false
		}
		s.pc, s.tr, s.born = pc, &quic.Transport{Conn: pc}, time.Now()
		made := s.made
		s.mu.Unlock()
		if ua, ok := pc.LocalAddr().(*net.UDPAddr); !ok || ua.Port != port {
			e.forgetMapping()
		}
		if made != nil {
			made()
		}
		return true
	}
}

// forgetMapping drops the gateway's mapping of a port that is no longer the
// endpoint's; its lease ends it there.
func (e *DirectEndpoint) forgetMapping() {
	e.mappedAt.Store(nil)
	go func() { // a round may hold it over its asks
		e.pm.mu.Lock()
		defer e.pm.mu.Unlock()
		e.pm.ext = netip.AddrPort{}
	}()
}
