// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/nfltr/nfltr/relaycore/platform/readahead"
)

// The carrier's TLS reads its socket through readahead, with the caller's
// dialer or without one: else Linux never grows the receiving party's
// window (platform/readahead).
func TestCarrierReadsAhead(t *testing.T) {
	t.Parallel()
	//realclock: real-socket smoke (without a dialer the carrier dials with a net.Dialer: only a kernel socket is one)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	used := false
	mine := func(ctx context.Context, network, addr string) (net.Conn, error) {
		used = true
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	for name, tr := range map[string]*http.Transport{"no dialer": {}, "the caller's dialer": {DialContext: mine}} {
		c := &Client{HTTP: &http.Client{Transport: tr}}
		conn, err := c.carrierHTTP().Transport.(*http.Transport).DialContext(t.Context(), "tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = conn.Close()
		if _, ok := conn.(*readahead.Conn); !ok {
			t.Errorf("%s: the carrier dials %T, want *readahead.Conn", name, conn)
		}
	}
	if !used {
		t.Error("the caller's dialer was not used")
	}
}
