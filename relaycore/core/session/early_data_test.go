// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/nfltr/quic-go"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// The relay takes no early data: what a client sends before the handshake
// is done can be sent again by whoever saw it. A client that comes back
// with a session ticket and asks to send early gets a whole handshake.
func TestAgentLinkTakesNoEarlyData(t *testing.T) {
	t.Parallel()
	_, addr := qadListener(t)
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: pc}
	defer pc.Close() //nolint:errcheck
	defer tr.Close() //nolint:errcheck
	tickets := ticketCache{tls.NewLRUClientSessionCache(1), make(chan struct{}, 8)}
	tc := &tls.Config{InsecureSkipVerify: true, ServerName: "relay", NextProtos: []string{qadALPN}, ClientSessionCache: tickets} //nolint:gosec // test-only self-signed relay cert
	for range 2 {
		q, err := tr.DialEarly(ctx, ua, tc, &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := q.AcceptUniStream(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case <-q.HandshakeComplete():
		case <-ctx.Done():
			t.Fatal("no handshake")
		}
		if q.ConnectionState().Used0RTT {
			t.Fatal("the relay took early data")
		}
		select {
		case <-tickets.got: // the next connection comes back with it
		case <-ctx.Done():
			t.Fatal("no session ticket: nothing to send early with")
		}
		_ = q.CloseWithError(0, "")
	}
}

// ticketCache tells of each session ticket it takes.
type ticketCache struct {
	tls.ClientSessionCache
	got chan struct{}
}

func (c ticketCache) Put(k string, s *tls.ClientSessionState) {
	c.ClientSessionCache.Put(k, s)
	select {
	case c.got <- struct{}{}:
	default:
	}
}
