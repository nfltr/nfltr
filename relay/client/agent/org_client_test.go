// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/tlsend"
)

// orgConn is a test client's end of an organisation session on raw, as
// nfnet's dial makes one: cfg's TLS on the relayed stream, then, at the
// handshake's end (Handshake, or the first Read or Write), the session
// framed inside it, by d's direct paths (DirectClient.Start) or, d nil,
// with the one stream (FixedSession). Read and Write are the session's
// bytes; a session that ended with its stream reads how the stream ended
// (DirectSession.Err: a TLS alert, a reset's reason), as nfnet's Conn.
// A deadline bounds the handshake and each Read's wait; it never resets
// the framed session (psConn's own deadline does: the agent's handshake
// bound).
type orgConn struct {
	raw  net.Conn
	tc   *tlsend.Conn
	d    *DirectClient
	once sync.Once
	err  error
	ds   *DirectSession
	c    net.Conn

	rmu    sync.Mutex
	pend   *orgRead
	readBy atomic.Pointer[time.Time]
}

func newOrgConn(raw net.Conn, cfg *tls.Config) *orgConn {
	return &orgConn{raw: raw, tc: tlsend.Client(raw, cfg)}
}

func (c *orgConn) HandshakeContext(ctx context.Context) error {
	c.once.Do(func() {
		if c.err = c.tc.HandshakeContext(ctx); c.err != nil {
			return
		}
		_ = c.tc.SetDeadline(time.Time{})
		c.frame()
	})
	return c.err
}

// frame frames the session inside its TLS, which is up (a head exchange,
// if any, done on TLS()).
func (c *orgConn) frame() {
	if c.d != nil {
		c.ds = c.d.Start(c.raw, c.tc)
	} else {
		c.ds = FixedSession(c.raw, c.tc)
	}
	c.c = c.ds.Conn()
}

func (c *orgConn) Handshake() error { return c.HandshakeContext(context.Background()) }

// ConnectionState is the TLS's the session is framed inside.
func (c *orgConn) ConnectionState() tls.ConnectionState { return c.tc.ConnectionState() }

func (c *orgConn) why(err error) error {
	if err != nil && c.ds.Err() != nil {
		return c.ds.Err()
	}
	return err
}

// Read reads the session's bytes. A read deadline (SetDeadline,
// SetReadDeadline) bounds the wait and resets nothing: the read goes on
// and the next Read takes what it brings.
func (c *orgConn) Read(p []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.pend == nil {
		r := &orgRead{done: make(chan struct{}), buf: make([]byte, len(p))}
		c.pend = r
		go func() {
			r.n, r.err = c.c.Read(r.buf)
			close(r.done)
		}()
	}
	r := c.pend
	ctx := context.Background()
	if d := c.readBy.Load(); d != nil && !d.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, *d)
		defer cancel()
	}
	select {
	case <-r.done:
	case <-ctx.Done():
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(p, r.buf[:r.n])
	if n < r.n { // a shorter p than the read's: the rest waits
		r.buf, r.n = r.buf[n:], r.n-n
		return n, nil
	}
	c.pend = nil
	return n, c.why(r.err)
}

// orgRead is a Read under way on the session, or done and not yet taken.
type orgRead struct {
	done chan struct{}
	buf  []byte
	n    int
	err  error
}

func (c *orgConn) Write(p []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	n, err := c.c.Write(p)
	return n, c.why(err)
}

func (c *orgConn) CloseWrite() error {
	if err := c.Handshake(); err != nil {
		return err
	}
	return c.c.(interface{ CloseWrite() error }).CloseWrite()
}

func (c *orgConn) Close() error {
	if c.c == nil {
		return c.tc.Close()
	}
	return c.c.Close()
}

// Reset is the session's reset.
func (c *orgConn) Reset() error {
	if c.c == nil {
		return c.tc.Reset()
	}
	return c.c.(interface{ Reset() error }).Reset()
}

func (c *orgConn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *orgConn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

func (c *orgConn) SetDeadline(t time.Time) error {
	if c.c == nil {
		_ = c.tc.SetDeadline(t)
	}
	c.readBy.Store(&t)
	return nil
}
func (c *orgConn) SetReadDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *orgConn) SetWriteDeadline(time.Time) error  { return nil }
