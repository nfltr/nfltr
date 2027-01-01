// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

// memHost is one machine's sockets in memory, for tests in a
// testing/synctest bubble (a real socket's wait is not durable there, so
// the bubble's clock would never move): a datagram to any address
// reaches the socket bound to its port, from the sender's port at the
// address it was sent to (as a socket bound to every interface of one
// machine sees it); one to a port no socket holds is lost.
type memHost struct {
	mu    sync.Mutex
	next  int
	socks map[int]*memSock
}

func newMemHost() *memHost { return &memHost{next: 40000, socks: map[int]*memSock{}} }

// listen is a socket on a new port, closed at t's end.
func (h *memHost) listen(t *testing.T) *memSock {
	h.mu.Lock()
	for h.socks[h.next] != nil {
		h.next++
	}
	port := h.next
	h.mu.Unlock()
	s, err := h.listenPort(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// listenPort is a socket on port (EADDRINUSE when one holds it).
func (h *memHost) listenPort(port int) (*memSock, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.socks[port] != nil {
		return nil, &net.OpError{Op: "listen", Net: "udp", Err: syscall.EADDRINUSE}
	}
	s := &memSock{h: h, port: port, in: make(chan memPacket, 1024), done: make(chan struct{}), rd: makePipeDeadline()}
	h.socks[port] = s
	return s, nil
}

type memPacket struct {
	b    []byte
	from *net.UDPAddr
}

// memSock is a memHost's net.PacketConn (a plain one: quic-go's basic
// path, no WriteMsgUDP).
type memSock struct {
	h    *memHost
	port int
	in   chan memPacket
	done chan struct{}
	once sync.Once
	rd   pipeDeadline
}

func (s *memSock) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-s.in:
		return copy(b, p.b), p.from, nil
	default:
	}
	select {
	case p := <-s.in:
		return copy(b, p.b), p.from, nil
	case <-s.done:
		return 0, nil, net.ErrClosed
	case <-s.rd.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (s *memSock) WriteTo(b []byte, to net.Addr) (int, error) {
	select {
	case <-s.done:
		return 0, net.ErrClosed
	default:
	}
	ua, ok := to.(*net.UDPAddr)
	if !ok {
		var err error
		if ua, err = net.ResolveUDPAddr("udp", to.String()); err != nil {
			return 0, err
		}
	}
	s.h.mu.Lock()
	dst := s.h.socks[ua.Port]
	s.h.mu.Unlock()
	if dst == nil {
		return len(b), nil
	}
	select {
	case dst.in <- memPacket{b: append([]byte(nil), b...), from: &net.UDPAddr{IP: ua.IP, Port: s.port}}:
	default: // a full buffer drops, as a socket's
	}
	return len(b), nil
}

func (s *memSock) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.h.mu.Lock()
		delete(s.h.socks, s.port)
		s.h.mu.Unlock()
	})
	return nil
}

func (s *memSock) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv6unspecified, Port: s.port} }

// addr is the socket's loopback address.
func (s *memSock) addr() string {
	return (&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.port}).String()
}

func (s *memSock) SetDeadline(t time.Time) error     { return s.SetReadDeadline(t) }
func (s *memSock) SetReadDeadline(t time.Time) error { s.rd.set(t); return nil }
func (s *memSock) SetWriteDeadline(time.Time) error  { return nil }

// memConn is one end of an in-memory TCP connection (memPipe): a 64 KiB
// window each way, a half close, a reset.
type memConn struct {
	r, w   *pipeDir
	rd, wd pipeDeadline
	once   sync.Once
	done   chan struct{}
}

// errMemReset is what a memConn reads and writes after its peer's reset.
var errMemReset = &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}

// memPipe is both ends of one connection, closed at t's end.
func memPipe(t *testing.T) (*memConn, *memConn) {
	x, y := newMemConns()
	t.Cleanup(func() { _ = x.Close(); _ = y.Close() })
	return x, y
}

// newMemConns is both ends of one connection.
func newMemConns() (*memConn, *memConn) {
	a, b := newPipeDir(), newPipeDir()
	x := &memConn{r: a, w: b, rd: makePipeDeadline(), wd: makePipeDeadline(), done: make(chan struct{})}
	y := &memConn{r: b, w: a, rd: makePipeDeadline(), wd: makePipeDeadline(), done: make(chan struct{})}
	return x, y
}

func (c *memConn) Read(b []byte) (int, error) {
	d := c.r
	for {
		select {
		case <-c.done:
			return 0, net.ErrClosed
		case <-c.rd.wait():
			return 0, os.ErrDeadlineExceeded
		default:
		}
		d.mu.Lock()
		switch {
		case d.buf.n > 0:
			n := d.buf.pop(b)
			d.changed()
			d.mu.Unlock()
			return n, nil
		case d.err != nil:
			d.mu.Unlock()
			return 0, d.err
		case d.eof:
			d.mu.Unlock()
			return 0, io.EOF
		}
		sig := d.sig
		d.mu.Unlock()
		select {
		case <-sig:
		case <-c.rd.wait():
		case <-c.done:
		}
	}
}

func (c *memConn) Write(b []byte) (int, error) {
	d := c.w
	n := 0
	for {
		select {
		case <-c.done:
			return n, net.ErrClosed
		case <-c.wd.wait():
			return n, os.ErrDeadlineExceeded
		default:
		}
		d.mu.Lock()
		switch {
		case d.err != nil:
			d.mu.Unlock()
			return n, d.err
		case d.rclosed:
			d.mu.Unlock()
			return n, errMemReset
		case d.eof:
			d.mu.Unlock()
			return n, io.ErrClosedPipe
		}
		if k := d.buf.push(b[n:]); k > 0 {
			n += k
			d.changed()
		}
		if n == len(b) {
			d.mu.Unlock()
			return n, nil
		}
		sig := d.sig
		d.mu.Unlock()
		select {
		case <-sig:
		case <-c.wd.wait():
		case <-c.done:
		}
	}
}

// CloseWrite: the peer reads io.EOF after this end's bytes.
func (c *memConn) CloseWrite() error {
	c.w.mu.Lock()
	defer c.w.mu.Unlock()
	if !c.w.eof && c.w.err == nil {
		c.w.eof = true
		c.w.changed()
	}
	return nil
}

// Close: the peer reads io.EOF after this end's bytes; its writes fail.
func (c *memConn) Close() error { c.end(nil); return nil }

// Reset: both ends fail (a TCP RST); the peer reads the bytes this end
// wrote before it first, as segments sent ahead of the RST arrive first.
func (c *memConn) Reset() error { c.end(errMemReset); return nil }

func (c *memConn) end(reset error) {
	c.once.Do(func() { close(c.done) })
	for _, d := range []*pipeDir{c.r, c.w} {
		d.mu.Lock()
		switch {
		case reset != nil:
			if d.err == nil {
				d.err = reset
				if d == c.r {
					d.buf.drop()
				}
			}
		case d == c.w:
			d.eof = true
		default:
			d.rclosed = true
			d.buf.drop()
		}
		d.changed()
		d.mu.Unlock()
	}
}

func (c *memConn) SetDeadline(t time.Time) error      { c.rd.set(t); c.wd.set(t); return nil }
func (c *memConn) SetReadDeadline(t time.Time) error  { c.rd.set(t); return nil }
func (c *memConn) SetWriteDeadline(t time.Time) error { c.wd.set(t); return nil }
func (c *memConn) LocalAddr() net.Addr                { return pipeAddr{} }
func (c *memConn) RemoteAddr() net.Addr               { return pipeAddr{} }

// memEcho is a targets' dial (ServiceTable.dial) to an echo server in
// memory: tcp echoes until the client's end, udp echoes each datagram.
func memEcho(t *testing.T) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(_ context.Context, network, _ string) (net.Conn, error) {
		if network == "udp" { // a connected socket: one Read per datagram
			c, s := net.Pipe()
			t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
			go func() {
				b := make([]byte, 64<<10)
				for {
					n, err := s.Read(b)
					if err != nil {
						return
					}
					if _, err := s.Write(b[:n]); err != nil {
						return
					}
				}
			}()
			return c, nil
		}
		c, s := memPipe(t)
		go func() {
			_, _ = io.Copy(s, s)
			_ = s.CloseWrite()
		}()
		return c, nil
	}
}

// after is closed d from now on the test's clock (a bubble's in a
// synctest test).
func after(t *testing.T, d time.Duration) <-chan struct{} {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx.Done()
}

// pause waits d on the test's clock.
func pause(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// settleAtEnd, first in a synctest bubble: its last cleanup lets a minute
// pass, so the goroutines' bounded waits (a reset's, a detach bound) run
// out before the bubble ends, as leakcheck waits for them in a run on the
// real clock (a bubble's time stops once its function returned).
func settleAtEnd(t *testing.T) { t.Cleanup(func() { pause(time.Minute) }) }

// dialer is a datagram flow's dial (ServiceTable.dial "udp"): a socket of
// h's connected to addr.
func (h *memHost) dialer(t *testing.T) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(_ context.Context, _, addr string) (net.Conn, error) {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		return &memUDPConn{memSock: h.listen(t), remote: ua}, nil
	}
}

// memUDPConn is a connected memSock: it reads only its peer's datagrams.
type memUDPConn struct {
	*memSock
	remote *net.UDPAddr
}

func (c *memUDPConn) Read(b []byte) (int, error) {
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return 0, err
		}
		if from.(*net.UDPAddr).Port == c.remote.Port {
			return n, nil
		}
	}
}

func (c *memUDPConn) Write(b []byte) (int, error) { return c.WriteTo(b, c.remote) }
func (c *memUDPConn) RemoteAddr() net.Addr        { return c.remote }

// LocalAddr is the socket's address on the route to its peer.
func (c *memUDPConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: c.remote.IP, Port: c.port} }
