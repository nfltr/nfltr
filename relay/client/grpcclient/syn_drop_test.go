// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcclient

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/test/bufconn"
)

// synDropPath stands in for a network that drops packets silently (a NAT
// or uplink gone, no RST) until upAt: a TCP dial made while the path is
// down has its SYN lost and the kernel sends it again only at its
// retransmission times (Linux: 1, 3 and 7 s after the dial), so the dial
// connects (to relay) at the first of those after the path is back, or never.
type synDropPath struct {
	upAt  time.Time
	relay *bufconn.Listener
}

func (p *synDropPath) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	start := time.Now()
	for _, retransmit := range []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second} {
		sent, cancel := context.WithDeadline(ctx, start.Add(retransmit))
		<-sent.Done()
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !time.Now().Before(p.upAt) {
			return p.relay.DialContext(ctx)
		}
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestDialNoticesAPathBackFromSilentDropsWithinASecond: a relay dial made
// while the path drops every packet connects within about a second of the
// path's return, not at the kernel's next SYN retransmission (here 3.5 s
// later: one dial, as before relayDial) or the next connect attempt (up to
// the 10 s connect timeout later): the dx-compare home sidecar came back up
// to 3 s after its uplink.
func TestDialNoticesAPathBackFromSilentDropsWithinASecond(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ln := bufconn.Listen(1 << 16)
		defer ln.Close() //nolint:errcheck
		accepted := make(chan struct{})
		go func() {
			defer close(accepted)
			if c, err := ln.Accept(); err == nil {
				_ = c.Close()
			}
		}()
		// Back 3.5 s into the dial: between the kernel's retransmissions at 3
		// and 7 s.
		back := time.Now().Add(3500 * time.Millisecond)
		path := &synDropPath{upAt: back, relay: ln}
		ctx, cancel := context.WithTimeout(context.Background(), relayReconnectParams.MinConnectTimeout)
		defer cancel()
		c, err := staggeredDial(ctx, "relay.test:443", path.dial)
		if err != nil {
			t.Fatalf("not connected %s after the path came back: %v", time.Since(back), err)
		}
		_ = c.Close()
		if took := time.Since(back); took > 1500*time.Millisecond {
			t.Fatalf("connected %s after the path came back; want within about a second", took)
		}
		t.Logf("connected %s after the path came back", time.Since(back))
		<-accepted
	})
}
