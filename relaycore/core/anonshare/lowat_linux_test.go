// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"syscall"
	"testing"
)

// wrapped is a relay conn wrapper that embeds its net.Conn (tlsbatch's).
type wrapped struct{ net.Conn }

// TestLimitUnsentFindsTheSocket: through TLS and an embedding wrapper,
// the carrier's socket gets TCP_NOTSENT_LOWAT (the host's sysctl does
// not reach accepted sockets).
func TestLimitUnsentFindsTheSocket(t *testing.T) {
	t.Parallel()
	//realclock: kernel behaviour (a real TCP socket's TCP_NOTSENT_LOWAT)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			defer c.Close()
			_, _ = c.Read(make([]byte, 1))
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	limitUnsent(tls.Server(&wrapped{c}, &tls.Config{}))
	rc, _ := c.(*net.TCPConn).SyscallConn()
	var got int
	_ = rc.Control(func(fd uintptr) { got, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotsentLowat) })
	if err != nil || got != NotsentLowat {
		t.Fatalf("TCP_NOTSENT_LOWAT %d (%v), want %d", got, err, NotsentLowat)
	}
}

// TestClientCarrierLimitsUnsent: a carrier the client dials gets
// TCP_NOTSENT_LOWAT too. Without it a pool carrier recovering a loss
// takes megabytes of records into its send buffer, and the receiver's
// in-order delivery waits on them while the other carriers idle.
func TestClientCarrierLimitsUnsent(t *testing.T) {
	t.Parallel()
	//realclock: kernel behaviour (a real TCP socket's TCP_NOTSENT_LOWAT)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var raw net.Conn
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		raw = c
		return c, err
	}}}
	c, err := h1Client(hc, false).Transport.(*http.Transport).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rc, _ := raw.(*net.TCPConn).SyscallConn()
	var got int
	_ = rc.Control(func(fd uintptr) { got, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotsentLowat) })
	if err != nil || got != NotsentLowat {
		t.Fatalf("TCP_NOTSENT_LOWAT %d (%v), want %d", got, err, NotsentLowat)
	}
}
