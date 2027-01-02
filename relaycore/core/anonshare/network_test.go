// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// testNetwork is a device's network a test changes.
type testNetwork struct {
	mu      sync.Mutex
	src     netip.Addr
	changed []func()
}

func (n *testNetwork) Source(netip.AddrPort) (netip.Addr, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.src, n.src.IsValid()
}

func (n *testNetwork) Watch(_ context.Context, changed func()) {
	n.mu.Lock()
	n.changed = append(n.changed, changed)
	n.mu.Unlock()
}

func (n *testNetwork) change(src string) {
	n.mu.Lock()
	n.src, _ = netip.ParseAddr(src)
	fs := n.changed
	n.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

// TestNetworkChangeDropsTheSpare: a mailbox on TCP with a QUIC session up
// beside it changes its network, and UDP no longer passes. A change that
// leaves the source address keeps the carrier; one that moves it opens the
// next at once over TCP: taken for it, the session of the old network was
// waited on for its answer, which never came.
func TestNetworkChangeDropsTheSpare(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		gate := &gateUDP{}
		qr := newQUICRelayWrap(t, true, "127.0.0.1:443", func(pc net.PacketConn) net.PacketConn {
			gate.PacketConn = pc
			return gate
		})
		dev := &testNetwork{}
		dev.change("192.0.2.1")
		qr.cl.Net = dev
		at := netip.MustParseAddrPort("203.0.113.1:443")
		qr.cl.at.Store(&at) // the in-memory relay's connections name no address
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		o, err := qr.cl.Open(ctx, KindPair, 0)
		if err != nil {
			t.Fatal(err)
		}
		mb := o.Mailbox.(*HTTPMailbox)
		defer mb.Close()
		first, err := mb.carrier(ctx)
		if err != nil {
			t.Fatal(err)
		}
		gate.open.Store(true)
		for by := time.Now().Add(2 * quicDialBound); !mb.hasSpare(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(by) {
				t.Fatal("no spare QUIC session came up")
			}
		}
		dev.change("192.0.2.1")
		time.Sleep(time.Second)
		if c, _ := mb.carrier(ctx); c != first || !mb.hasSpare() {
			t.Fatal("a change that left the route as it was ended the carrier or its spare")
		}
		gate.open.Store(false)
		dev.change("192.0.2.2")
		short, done := context.WithTimeout(ctx, time.Second)
		defer done()
		for {
			c, err := mb.carrier(short) // waits while none is up
			if err != nil {
				t.Fatalf("no other carrier within 1 s of the change: %v", err)
			}
			if c != first {
				break
			}
			time.Sleep(time.Millisecond)
		}
	})
}
