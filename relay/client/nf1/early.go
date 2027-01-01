// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1

import (
	"net"

	"github.com/nfltr/nfltr/relay/client/capaddr"
)

// AnswerConn is a session opened at the address's relay whose first Read
// takes the answers to the open: the relay's (Answered) and the rendezvous
// answer (ReadAnswer, CheckKind). ClientTLS runs on it as soon as the open
// is sent: its ClientHello depends on no answer and carries no secret, so
// it travels with the open, and the answers are checked before TLS reads
// the server's first byte (the client still acts on nothing the server
// sent before the pin and the record are checked). This saves the open's
// round trip through the relay and the agent; the wire and the server are
// unchanged. Guard: nfnet TestNF1ClientHelloGoesWithOpen.
type AnswerConn struct {
	net.Conn
	addr     capaddr.Address
	answered func() error
	check    func(hints []byte) error
	read     bool
	hints    []byte
	err      error
}

// EarlyAnswer is conn as an AnswerConn; answered waits for the relay's
// answer to the open (nil once it came), its error returned as is. The
// answer is to be of the dial's kind (CheckKind), and of a listener served
// with an account: the session is never framed for direct paths, so it
// could never leave the relay.
func EarlyAnswer(conn net.Conn, addr capaddr.Address, datagram bool, answered func() error) *AnswerConn {
	return CheckedAnswer(conn, addr, answered, func(hints []byte) error {
		if err := CheckKind(hints, datagram); err != nil {
			return err
		}
		if Anonymous(hints) {
			return ErrDirectRequired
		}
		return nil
	})
}

// MessageAnswer is EarlyAnswer for a small message (HintMessage): a listener
// served with no account is to take them.
func MessageAnswer(conn net.Conn, addr capaddr.Address, answered func() error) *AnswerConn {
	return CheckedAnswer(conn, addr, answered, func(hints []byte) error {
		if err := CheckKind(hints, false); err != nil {
			return err
		}
		if Anonymous(hints) && !TakesMessages(hints) {
			return ErrDirectRequired
		}
		return nil
	})
}

// CheckedAnswer is EarlyAnswer with the dial's own check of the answer's
// hints, once the address's key and record were checked (ReadAnswer) and
// before TLS reads: its error is the session's.
func CheckedAnswer(conn net.Conn, addr capaddr.Address, answered func() error, check func(hints []byte) error) *AnswerConn {
	return &AnswerConn{Conn: conn, addr: addr, answered: answered, check: check}
}

// Read takes the answers at the first call; their failure is every
// call's error (Err).
func (a *AnswerConn) Read(p []byte) (int, error) {
	if err := a.Err(); err != nil {
		return 0, err
	}
	return a.Conn.Read(p)
}

// Err takes the answers if no Read did yet and returns their failure (nil
// once they were taken): after a failed handshake it says more than the
// handshake's error (a refused open fails the ClientHello's write before
// TLS reads), so callers check it first. Not concurrent with Read.
func (a *AnswerConn) Err() error {
	if !a.read {
		a.read = true
		if a.err = a.answered(); a.err == nil {
			a.hints, a.err = ReadAnswer(a.Conn, a.addr)
			if a.err == nil {
				a.err = a.check(a.hints)
			}
		}
	}
	return a.err
}

// Hints are the rendezvous answer's hints once it was taken.
func (a *AnswerConn) Hints() []byte { return a.hints }

// sessionEnd is the end of the session under an AnswerConn (a link
// session's): its half close with the far end's acknowledgement, and its
// reset.
type sessionEnd interface {
	CloseWrite() error
	CloseWriteSyncReceived(received func()) error
	Reset() error
}

// CloseWrite is the session's half close (its FIN; tlsend's CloseWrite
// after the close_notify); on a conn without one, nothing.
func (a *AnswerConn) CloseWrite() error {
	if s, ok := a.Conn.(sessionEnd); ok { // a link session: its FIN
		return s.CloseWrite()
	}
	return nil
}

// CloseWriteSyncReceived is the session's (link.Session's): tlsend's
// CloseWriteSync half-closes it after the close_notify and waits for the
// far end's ENDACK. On a conn without one it only runs received. Hidden
// behind net.Conn, a relayed early dial's Close sent no FIN: its whole
// close then reached the listener before its end was acknowledged, a reset
// there (link WIRE.md 13).
func (a *AnswerConn) CloseWriteSyncReceived(received func()) error {
	if s, ok := a.Conn.(sessionEnd); ok { // a link session: its FIN, then the far end's ENDACK
		return s.CloseWriteSyncReceived(received)
	}
	received()
	return nil
}

// HoldEndAck and AckEnd are the session's (link.Session's): tlsend's
// TakeEnd holds the end's acknowledgement while a byte before it is
// unread. On a conn without them, nothing.
func (a *AnswerConn) HoldEndAck() {
	if s, ok := a.Conn.(endAcker); ok {
		s.HoldEndAck()
	}
}

func (a *AnswerConn) AckEnd() {
	if s, ok := a.Conn.(endAcker); ok {
		s.AckEnd()
	}
}

type endAcker interface {
	HoldEndAck()
	AckEnd()
}

// Reset is the session's reset (tlsend's Reset: the peer reads a reset,
// never a clean end); on a conn without one, its Close.
func (a *AnswerConn) Reset() error {
	if s, ok := a.Conn.(sessionEnd); ok { // a link session: the peer reads a reset
		return s.Reset()
	}
	return a.Conn.Close()
}
