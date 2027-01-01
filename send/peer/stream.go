// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"net"
	"time"

	"github.com/nfltr/link"
)

// Stream is one stream of a Session: a net.Conn with a half close. Its
// writes wait while the other side does not read.
type Stream struct {
	Session *Session
	name    string
	s       *link.Session
}

var _ net.Conn = (*Stream)(nil)

// Name is the name the stream was opened with, on both sides.
func (s *Stream) Name() string { return s.name }

// Read reads what the other side wrote: io.EOF after its CloseWrite or
// Close, the session's Err when the session ended before that.
func (s *Stream) Read(p []byte) (int, error) {
	n, err := s.s.Read(p)
	return n, s.Session.why(err)
}

// Write sends p.
func (s *Stream) Write(p []byte) (int, error) {
	n, err := s.s.Write(p)
	return n, s.Session.why(err)
}

// CloseWrite ends this side's writing: the other side reads io.EOF after
// what was written, and can still write.
func (s *Stream) CloseWrite() error { return s.Session.why(s.s.CloseWrite()) }

// Close ends the stream both ways. What was written still arrives.
func (s *Stream) Close() error {
	s.Session.mu.Lock()
	delete(s.Session.streams, s)
	s.Session.mu.Unlock()
	return s.s.Close()
}

// LocalAddr and RemoteAddr name the session, not a machine: a session moves
// between paths.
func (s *Stream) LocalAddr() net.Addr { return s.s.LocalAddr() }

// RemoteAddr is LocalAddr's other end.
func (s *Stream) RemoteAddr() net.Addr { return s.s.RemoteAddr() }

// SetDeadline is net.Conn's.
func (s *Stream) SetDeadline(t time.Time) error { return s.s.SetDeadline(t) }

// SetReadDeadline is net.Conn's.
func (s *Stream) SetReadDeadline(t time.Time) error { return s.s.SetReadDeadline(t) }

// SetWriteDeadline is net.Conn's.
func (s *Stream) SetWriteDeadline(t time.Time) error { return s.s.SetWriteDeadline(t) }
