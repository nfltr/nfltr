// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package readahead gives TLS whole socket reads. crypto/tls reads about
// one record (16 KiB) per read, while the kernel hands over 64 KiB
// coalesced segments (GRO, loopback's TSO). Linux's receive buffer
// autotuning (tcp_rcv_space_adjust, 6.12: copied minus the bytes still
// queued) then sees a reader that lags at every measurement and never
// grows the window: an ack-clocked stream through a 300 ms path stays at
// ~110 KB a round trip, 0.36 MB/s. A Conn's Read takes up to Size off the
// socket in one read, into a pooled buffer that later Reads drain: only
// bytes already received are held, never a buffer while a Read waits.
package readahead

import (
	"io"
	"net"
	"sync"
	"syscall"
)

// Size is the most a Read takes beyond its buffer: a coalesced segment
// (64 KiB).
const Size = 64 << 10

var pool = sync.Pool{New: func() any { b := make([]byte, Size); return &b }}

func (c *Conn) get() *[]byte  { c.held++; return pool.Get().(*[]byte) }
func (c *Conn) put(b *[]byte) { c.held--; pool.Put(b) }

// Conn reads its net.Conn ahead when that is a socket (syscall.Conn, never
// a wrapper's socket: it may hold bytes of its own); one reader at a time
// (as crypto/tls reads).
type Conn struct {
	net.Conn
	rc   syscall.RawConn // nil: Read passes through
	buf  *[]byte         // received and not yet returned: (*buf)[r:w]
	r, w int
	// fill's read, its result: set once, not a closure per read (no
	// allocation per Read: small messages' CPU)
	readFd func(fd uintptr) bool
	n      int
	rerr   error
	held   int // buffers out of the pool (the tests')
}

// New wraps c.
func New(c net.Conn) *Conn {
	rc := &Conn{Conn: c}
	if sc, ok := c.(syscall.Conn); ok && unix {
		rc.rc, _ = sc.SyscallConn()
		rc.readFd = rc.readSocket
	}
	return rc
}

// Read returns what an earlier Read took ahead, else reads the socket: one
// read of up to Size (the kernel measures the reader at each read, so the
// read that empties the queue must be one), into a pooled buffer taken
// only for the read itself, never while it waits for bytes.
func (c *Conn) Read(p []byte) (int, error) {
	if c.buf == nil {
		if c.rc == nil || len(p) >= Size {
			return c.Conn.Read(p)
		}
		if err := c.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, (*c.buf)[c.r:c.w])
	if c.r += n; c.r == c.w {
		c.put(c.buf)
		c.buf = nil // drained
	}
	return n, nil
}

// fill reads the socket into a pooled buffer, waiting (without one) until
// it holds bytes; io.EOF at its end.
func (c *Conn) fill() error {
	c.buf, c.n, c.rerr = nil, 0, nil
	err := c.rc.Read(c.readFd)
	if err == nil && c.rerr == nil {
		c.r, c.w = 0, c.n
		return nil
	}
	if c.buf != nil {
		c.put(c.buf)
		c.buf = nil
	}
	if err == nil {
		err = c.rerr
	}
	if err == io.EOF {
		return err
	}
	return &net.OpError{Op: "read", Net: c.LocalAddr().Network(), Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: err}
}

// readSocket is fill's read: true once it has bytes or an error.
func (c *Conn) readSocket(fd uintptr) bool {
	c.buf = c.get()
	c.n, c.rerr = readNow(fd, *c.buf)
	if c.n > 0 || c.rerr != nil {
		return true
	}
	c.put(c.buf) // nothing queued: wait for bytes without a buffer
	c.buf = nil
	return false
}

// NetConn is the conn c reads (as tls.Conn's and session.PrefixConn's
// NetConn).
func (c *Conn) NetConn() net.Conn { return c.Conn }

type listener struct{ net.Listener }

func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return New(c), nil
}

// Listen wraps l's conns (New).
func Listen(l net.Listener) net.Listener { return listener{l} }
