// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package pipenet is an in-memory listener for the frontends' tests: Dial
// hands it one end of a net.Pipe, so a server and its clients run inside a
// testing/synctest bubble (a real socket does not).
package pipenet

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
)

// Listener is a net.Listener its Dial connects to.
type Listener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	port  atomic.Int32
}

// Listen returns a listener at 127.0.0.1:443; each connection's client end
// has a port of its own.
func Listen() *Listener {
	return &Listener{conns: make(chan net.Conn), done: make(chan struct{})}
}

// Dial connects to l once l accepts.
func (l *Listener) Dial() (net.Conn, error) {
	return l.DialContext(context.Background(), "tcp", "")
}

// DialContext is Dial, ending with ctx (http.Transport's DialContext).
func (l *Listener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c, s := net.Pipe()
	ca := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000 + int(l.port.Add(1))}
	select {
	case l.conns <- addrConn{s, l.Addr(), ca}:
		return addrConn{c, ca, l.Addr()}, nil
	case <-l.done:
	case <-ctx.Done():
	}
	_ = c.Close()
	_ = s.Close()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, net.ErrClosed
}

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener.
func (l *Listener) Close() error { l.once.Do(func() { close(l.done) }); return nil }

// Addr implements net.Listener.
func (l *Listener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

// addrConn is a conn with the addresses given.
type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c addrConn) LocalAddr() net.Addr  { return c.local }
func (c addrConn) RemoteAddr() net.Addr { return c.remote }
