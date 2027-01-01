// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package rtc

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nfltr/link/pathswitch"
)

// tcpStream is a pathswitch.Stream on a loopback TCP connection: the
// relayed epoch's stand-in.
type tcpStream struct{ *net.TCPConn }

func (s tcpStream) Reset() error { _ = s.SetLinger(0); return s.Close() }

func tcpPair(t *testing.T) (tcpStream, tcpStream) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return tcpStream{c.(*net.TCPConn)}, tcpStream{s.(*net.TCPConn)}
}

// gated is a Stream whose reads wait while its gate is shut: a receiver
// that stops reading the data channel, so the sender's queue stays above
// High unmoved (pion's receive window is the association's).
type gated struct {
	*Stream
	open chan struct{}
}

func (g gated) Read(p []byte) (int, error) { <-g.open; return g.Stream.Read(p) }

// TestStallHandsOffToAnotherStream (spec/StripeHandoff.tla in relay-core):
// a pathswitch session on a data channel that stalls mid-transfer: the
// safety net fails the write with ErrStalled and closes the channel, the
// session moves to another stream (the relay's stand-in) and resumes at
// the receiver's count: every byte arrives once, in order.
func TestStallHandsOffToAnotherStream(t *testing.T) {
	a, b := pair(t)
	a.w.Stall = time.Second
	g := gated{b, make(chan struct{})}
	stalled := make(chan error, 1)
	cfg := pathswitch.Config{Window: 8 << 20, Detach: 30 * time.Second}
	ccfg := cfg
	rc, rs := tcpPair(t)
	var cl *pathswitch.Conn
	ccfg.OnStreamEnd = func(_ uint64, err error) {
		select {
		case stalled <- err:
		default:
			return // the relayed stream's end: not this test's
		}
		if _, err := cl.Move(rc, "relay", func(uint64) []byte { return nil }); err != nil {
			t.Error(err)
		}
	}
	cl = pathswitch.Client(a, "direct", ccfg)
	sv := pathswitch.Server(g, "direct", cfg)
	attached := make(chan error, 1)
	go func() {
		o, err := pathswitch.ReadOpen(rs)
		if err == nil {
			err = sv.Attach(o, "relay")
		}
		close(g.open) // the dead channel's reader goes on: late bytes, dropped
		attached <- err
	}()
	src := make([]byte, 24<<20)
	_, _ = rand.Read(src)
	werr := make(chan error, 1)
	go func() {
		if _, err := cl.Write(src); err != nil {
			werr <- err
			return
		}
		werr <- cl.CloseWrite()
	}()
	select {
	case err := <-stalled:
		if !errors.Is(err, ErrStalled) {
			t.Fatalf("the data channel ended with %v, want ErrStalled", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the stalled data channel never ended")
	}
	if err := <-attached; err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(sv)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("writer: %v", err)
	}
	if !bytes.Equal(got, src) {
		t.Fatalf("got %d bytes, not the %d sent in order", len(got), len(src))
	}
	if cl.Path() != "relay" {
		t.Fatalf("path %q, want relay", cl.Path())
	}
}

// TestSlowAppIsNotAStall: a receiver whose application stops reading for
// longer than the safety net does not stall the data channel: pathswitch
// reads the channel whatever the application does and its window holds
// the sender, so the queue drains (a stall of the browser path is not our
// receiver's back-pressure).
//
// The safety net must outlast SCTP's own loss recovery: the queue moves
// only on SACKs, and a lost tail waits out a T3-rtx timeout of at least
// RTO.Min (1 s, pion sctp rtx_timer.go rtoMin), doubled if the
// retransmission is lost too: 1 s + 2 s frozen on a live channel (loopback
// UDP drops under a loaded CI). A 1 s Stall cut such a channel and, with
// no other stream, the session detached (ErrDetached after 30 s). 4 s:
// those 3 s plus a second of scheduling slack.
func TestSlowAppIsNotAStall(t *testing.T) {
	a, b := pair(t)
	a.w.Stall = 4 * time.Second
	cfg := pathswitch.Config{Window: 8 << 20, MaxWindow: 16 << 20}
	cl := pathswitch.Client(a, "direct", cfg)
	sv := pathswitch.Server(b, "direct", cfg)
	src := make([]byte, 24<<20)
	_, _ = rand.Read(src)
	werr := make(chan error, 1)
	go func() {
		if _, err := cl.Write(src); err != nil {
			werr <- err
			return
		}
		werr <- cl.CloseWrite()
	}()
	head := make([]byte, 4<<20)
	if _, err := io.ReadFull(sv, head); err != nil {
		t.Fatal(err)
	}
	time.Sleep(a.w.Stall + 2*time.Second) // the application reads nothing past Stall and Write's 1 s re-check
	if q := a.d.BufferedAmount(); q > High {
		t.Fatalf("queue %d above High after the pause", q)
	}
	rest, err := io.ReadAll(sv)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("writer: %v", err)
	}
	if !bytes.Equal(append(head, rest...), src) {
		t.Fatal("bytes lost or out of order")
	}
}
