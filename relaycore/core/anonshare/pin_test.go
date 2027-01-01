// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// pinnedClient is a Client to qr pinned to identity key pub.
func pinnedClient(qr *quicRelay, pub ed25519.PublicKey) *Client {
	return &Client{HTTP: qr.httpClient(), Base: qr.srv.URL, Pin: relaylist.PinOf(pub), tune: qr.tn}
}

// TestPinnedRelayCarriers (spec/RelayList.tla Dial): a relay
// proves its identity key on each connection before anything is sent on
// it: a client pinned to it runs a share over QUIC, over the HTTPS stream
// (UDP blocked) and over WebSocket; pinned to another key, its open gets
// relaylist.ErrPin and no request but the proof reaches the relay; a relay
// that proves nothing (no identity key) is refused the same way.
func TestPinnedRelayCarriers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pub, id, _ := ed25519.GenerateKey(nil)
		other, _, _ := ed25519.GenerateKey(nil)

		qr := newQUICRelayID(t, true, "127.0.0.1:443", nil, id)
		qr.tn.headStart = 5 * time.Second
		s, r, _, rmb := shareConns(t, ctx, pinnedClient(qr, pub))
		moveToQUIC(t, ctx, rmb)
		transfer(t, ctx, s, r, 16, nil)
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q != 2 || tc != 1 {
			t.Fatalf("pinned, QUIC: %d carriers over QUIC, %d over TCP; want both over QUIC, one after its claim over TCP", q, tc)
		}

		blocked := newQUICRelayID(t, false, "127.0.0.1:443", nil, id)
		blocked.tn.headStart = 5 * time.Second
		s, r, _, _ = shareConns(t, ctx, pinnedClient(blocked, pub))
		transfer(t, ctx, s, r, 16, nil)
		if q, tc := blocked.quic.Load(), blocked.tcp.Load(); q != 0 || tc != 2 {
			t.Fatalf("pinned, UDP blocked: %d over QUIC, %d over TCP; want both over TCP", q, tc)
		}

		ws := pinnedClient(blocked, pub)
		ws.Dial = DialWebSocket
		s, r, _, _ = shareConns(t, ctx, ws)
		transfer(t, ctx, s, r, 16, nil)
		if blocked.ws.Load() != 2 {
			t.Fatalf("pinned, WebSocket: %d WebSocket carriers, want 2", blocked.ws.Load())
		}

		// QUIC on its own port answering under another key: carries nothing;
		// both carriers come up over the proven HTTPS stream.
		_, otherID, _ := ed25519.GenerateKey(nil)
		mixed := newQUICRelayID(t, false, "127.0.0.1:443", nil, id)
		mixed.tn.headStart = 5 * time.Second
		pc := mixed.listenUDP(t, 4443)
		q, err := ListenQUIC(QUICConfig{PacketConn: pc, TLS: mixed.srv.TLS, Budget: quicBudgetOf(t)})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = q.Serve(Prove(otherID, mixed.h)) }()
		t.Cleanup(func() {
			c, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = q.Close(c)
		})
		mixed.rv.QUICPort = pc.LocalAddr().(*net.UDPAddr).Port
		s, r, _, _ = shareConns(t, ctx, pinnedClient(mixed, pub))
		transfer(t, ctx, s, r, 16, nil)
		if q, tc := mixed.quic.Load(), mixed.tcp.Load(); q != 0 || tc != 2 {
			t.Fatalf("QUIC under another key: %d over QUIC, %d over TCP; want none over QUIC", q, tc)
		}

		for name, rq := range map[string]struct {
			qr  *quicRelay
			pin ed25519.PublicKey
		}{
			"another key":   {newQUICRelayID(t, true, "127.0.0.1:443", nil, id), other},
			"no proof made": {newQUICRelay(t, true), pub},
		} {
			_, err := pinnedClient(rq.qr, rq.pin).Open(ctx, KindShare, 0)
			var pe relaylist.ErrPin
			if !errors.As(err, &pe) {
				t.Fatalf("%s: open %v, want relaylist.ErrPin", name, err)
			}
			if n := rq.qr.rv.Len(); n != 0 {
				t.Fatalf("%s: the relay took %d opens, want none (nothing sent before the proof)", name, n)
			}
		}
	})
}
