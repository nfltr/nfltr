// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"bytes"
	"context"
)

// MaxDatagram is the most bytes one datagram holds, on every path: it fits
// the smallest packet a direct path has (1,200 bytes), so nothing is split.
const MaxDatagram = 1100

// datagramsKept is how many datagrams wait for ReceiveDatagram; more push out
// the oldest.
const datagramsKept = 128

// Datagrams reports whether datagrams go now: the session is on a direct
// path. It can change at any time, as Direct can. Through the relay none go,
// so with RelayOnly on either side none ever do.
func (s *Session) Datagrams() bool {
	select {
	case <-s.done:
		return false
	case <-s.up:
		return s.datagrams != nil && s.datagrams.Now()
	default:
		return false
	}
}

// SendDatagram sends p to the other side's ReceiveDatagram, whole and at once
// or not at all: it is never sent again, never split and never put on a
// stream. nil says that it left this program's hands, not that it arrived. It
// never waits: when more are sent than the path takes, the oldest waiting are
// dropped, and a stream that has bytes to send keeps about half the path. After
// a moment in which the path carried nothing, up to 64 that waited come late:
// put a number or a time in each. A direct path that breaks is noticed within
// about four seconds, and what is sent until then is lost.
//
// Where none go it returns ErrNoDatagrams, for one over MaxDatagram bytes
// ErrDatagramSize, and once the session ended Err.
func (s *Session) SendDatagram(p []byte) error {
	if len(p) > MaxDatagram {
		return ErrDatagramSize
	}
	if err := s.Err(); err != nil {
		return err
	}
	if !s.Datagrams() || s.datagrams.Send(bytes.Clone(p)) != nil {
		return ErrNoDatagrams
	}
	return nil
}

// ReceiveDatagram waits for the other side's next datagram. They come in the
// order they arrive, which need not be the order they were sent; some never
// come; none comes twice. The newest 128 wait for this call, older ones are
// dropped. Once the session ended it returns Err, as Accept does.
func (s *Session) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case p := <-s.came:
		return p, nil
	default:
	}
	select {
	case p := <-s.came:
		return p, nil
	case <-s.done:
		return nil, s.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// keep has p wait for ReceiveDatagram. The connection's one reader calls it.
func (s *Session) keep(p []byte) {
	if len(p) > MaxDatagram { // none of this package's
		return
	}
	for p = bytes.Clone(p); ; {
		select {
		case s.came <- p:
			return
		default:
		}
		select {
		case <-s.came:
		default:
		}
	}
}
