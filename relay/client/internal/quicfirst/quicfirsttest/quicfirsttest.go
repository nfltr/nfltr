// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package quicfirsttest is the lossy path the tests of the two races of
// QUIC against TCP (the agent link's, an nf1 data connection's) share.
package quicfirsttest

import (
	"net"
	"sync/atomic"
	"time"
)

// Path is a client's UDP socket on a path with a round trip of RTT (it
// passes on the way out) that loses one datagram: the DropOut-th the
// client sends or the DropIn-th it is sent, counted from 1 (0: none).
type Path struct {
	net.PacketConn
	RTT             time.Duration
	DropOut, DropIn int32
	out, in         atomic.Int32
}

// WriteTo sends b, which arrives after RTT, unless it is the one
// lost.
func (p *Path) WriteTo(b []byte, to net.Addr) (int, error) {
	if p.out.Add(1) == p.DropOut {
		return len(b), nil
	}
	b = append([]byte(nil), b...)
	time.AfterFunc(p.RTT, func() { _, _ = p.PacketConn.WriteTo(b, to) })
	return len(b), nil
}

// ReadFrom returns the next datagram that is not the one lost.
func (p *Path) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := p.PacketConn.ReadFrom(b)
		if err != nil || p.in.Add(1) != p.DropIn {
			return n, from, err
		}
	}
}

// Dropped reports whether the path lost its datagram.
func (p *Path) Dropped() bool {
	return p.DropOut > 0 && p.out.Load() >= p.DropOut || p.DropIn > 0 && p.in.Load() >= p.DropIn
}
