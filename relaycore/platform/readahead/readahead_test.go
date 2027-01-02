// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package readahead

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// pair is a connected loopback socket pair: c accepted through Listen.
func pair(t *testing.T) (c *Conn, peer net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck
	peer, err = net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	a, err := Listen(l).Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close(); _ = peer.Close() })
	return a.(*Conn), peer
}

// A Read that fills its buffer (crypto/tls's ~16 KiB) also takes what the
// socket holds, so the kernel sees the reader keep up: the mutant that
// reads only into p leaves it queued.
func TestFullReadTakesTheQueue(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("unix: elsewhere a Read passes through")
	}
	c, peer := unixPair(t)
	data := make([]byte, 48<<10)
	_, _ = rand.Read(data)
	if _, err := peer.Write(data); err != nil {
		t.Fatal(err)
	}
	_ = peer.Close()
	p := make([]byte, 16<<10)
	if _, err := io.ReadFull(c.Conn, p[:1]); err != nil { // wait for the bytes to arrive
		t.Fatal(err)
	}
	got := append([]byte(nil), p[:1]...)
	n, err := c.Read(p)
	if err != nil || n != len(p) {
		t.Fatalf("Read = %d, %v; want %d", n, err, len(p))
	}
	got = append(got, p[:n]...)
	if c.buf == nil || c.w-c.r != len(data)-1-len(p) {
		t.Fatalf("after a full Read the conn took %d bytes ahead, want the %d queued", c.w-c.r, len(data)-1-len(p))
	}
	for i := 0; ; i++ {
		if i > len(data) {
			t.Fatal("Reads return no bytes and no end: the drained buffer is still served")
		}
		n, err := c.Read(p)
		got = append(got, p[:n]...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, data) {
		t.Fatal("the bytes read differ from those sent")
	}
	if c.buf != nil {
		t.Fatal("drained, the conn still holds its buffer")
	}
}

// A Read that waits for bytes holds no buffer, and one whose bytes all
// fit p keeps none: an idle conn costs nothing (the first version held 64
// KiB per waiting conn: check-scaling gate 2's heap).
func TestWaitingReadHoldsNothing(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("unix: elsewhere a Read passes through")
	}
	c, peer := pair(t)
	// The Read finds nothing queued: it waits, and its peer writes then.
	read, waits := c.readFd, 0
	c.readFd = func(fd uintptr) bool {
		if read(fd) {
			return true
		}
		if waits++; c.held != 0 {
			t.Errorf("a waiting Read holds %d buffers", c.held)
		}
		if waits == 1 {
			_, _ = peer.Write([]byte("hello"))
		}
		return false
	}
	p := make([]byte, 16<<10)
	n, err := c.Read(p)
	if err != nil || string(p[:n]) != "hello" {
		t.Fatalf("Read = %q, %v", p[:n], err)
	}
	if waits == 0 {
		t.Fatal("the Read did not wait")
	}
	if c.buf != nil || c.held != 0 {
		t.Fatal("a Read whose bytes all fit p kept a buffer")
	}
	_ = peer.Close()
	if _, err := c.Read(p); !errors.Is(err, io.EOF) {
		t.Fatalf("after the peer closed: %v, want io.EOF", err)
	}
	_ = stalltest.SetReadDeadline(c, -time.Second)
	var ne net.Error
	if _, err := c.Read(p); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("past the deadline: %v, want a timeout net.Error", err)
	}
	if c.held != 0 {
		t.Fatal("an error kept a buffer")
	}
}

// Only a socket is read ahead: a wrapper may hold bytes of its own.
func TestWrapperPassesThrough(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	defer b.Close() //nolint:errcheck
	if New(a).rc != nil {
		t.Fatal("a conn that is not a socket is read ahead")
	}
}

// NetConn is the conn read, so code that walks to the socket still finds it.
func TestNetConn(t *testing.T) {
	t.Parallel()
	c, _ := pair(t)
	if _, ok := c.NetConn().(*net.TCPConn); !ok {
		t.Fatalf("NetConn is %T, want the socket", c.NetConn())
	}
}
