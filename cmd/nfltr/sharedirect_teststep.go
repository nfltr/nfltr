// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_teststep

package main

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/p2p"
)

// shareBrowserDirect is sharedirect.go's, with a test-tagged nfltr's two
// faults (the receive page's fallback cells; the released nfltr has no
// such switch). NFLTR_TEST_RTC_BLOCK=1: the sender gathers no WebRTC
// candidate, as if its UDP were blocked: the share must stay on the relay
// without a hang. NFLTR_TEST_RTC_STALL=1: each data channel's session ends
// 300 ms in, as a channel that stalls does: the share must finish over
// the relay (direct-lost).
func shareBrowserDirect(stun string) agent.BrowserDirect {
	b := &p2p.BrowserDirect{STUN: stun}
	if os.Getenv("NFLTR_TEST_RTC_BLOCK") == "1" {
		b.IPFilter = func(net.IP) bool { return false }
	}
	if os.Getenv("NFLTR_TEST_RTC_STALL") == "1" {
		return stalling{b}
	}
	return b
}

// stalling cuts each data channel 300 ms after its session was admitted:
// the channel itself, under the session's TLS (no close_notify), as a lost
// path does.
type stalling struct{ b *p2p.BrowserDirect }

func (s stalling) ServeBrowser(ctx context.Context, ctl net.Conn, l *nf1.Listener, serve func(context.Context, net.Conn)) {
	s.b.ServeBrowser(ctx, ctl, l, func(ctx context.Context, tc net.Conn) {
		//realclock: a fault of the real-browser cells, in a real process
		t := time.AfterFunc(300*time.Millisecond, func() {
			if n, ok := tc.(interface{ NetConn() net.Conn }); ok {
				_ = n.NetConn().Close()
			}
		})
		defer t.Stop()
		serve(ctx, tc)
	})
}
