// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestStrippedUpgradeFallsToWebSocket: UDP blocked, and a proxy answers
// the HTTPS stream's carrier 200 (its Upgrade stripped) but passes
// WebSocket: the share goes over WebSocket, the last carrier, and nothing
// tells the user to update.
func TestStrippedUpgradeFallsToWebSocket(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		qr.strip.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, _, _ := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 16, nil)
		if w, tc := qr.ws.Load(), qr.tcp.Load(); w != 2 || tc != 2 {
			t.Fatalf("carriers: %d over WebSocket after %d stripped HTTPS streams; want 2 after 2", w, tc)
		}
	})
}

// TestStrippedEverywhereNamesNextStep: a proxy strips the switch on the
// HTTPS stream and WebSocket alike: the error names the next step, never
// an update (nfltr is not too old).
func TestStrippedEverywhereNamesNextStep(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		qr.strip.Store(true)
		qr.stripWS.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		mb := qr.cl.mailbox(KindShare, "any-token", 0, true)
		defer mb.Close()
		_, err := mb.Recv(ctx)
		if err == nil || ctx.Err() != nil || strings.Contains(err.Error(), "update") || !strings.Contains(err.Error(), "check the relay address") {
			t.Fatalf("no carrier switched: %v; want the next step (check the relay address), not an update", err)
		}
	})
}

// TestProxyStripsRequestUpgrade: a proxy drops the carrier request's
// Upgrade (hop-by-hop) and passes WebSocket: the relay, seeing no
// Upgrade, refuses it as another version (notice update), and the share
// goes over WebSocket instead of telling the user to update.
func TestProxyStripsRequestUpgrade(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, direct, _ := carrierRelay(t, DefaultLimits)
		snd, rcv := pairOverHTTP(t, pipeBufferingProxy(t, direct))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		big := bytes.Repeat([]byte{7}, MaxFrame)
		if err := snd.Send(ctx, Frame{FrameWord, big}); err != nil {
			t.Fatal(err)
		}
		if f, err := rcv.Recv(ctx); err != nil || !bytes.Equal(f.Body, big) {
			t.Fatalf("a record behind a proxy that strips Upgrade: %d bytes, %v", len(f.Body), err)
		}
	})
}

// TestVersionRefusalNamesUpdate: the relay itself refuses the carrier's
// version (notice update) on every carrier: that is the answer, and it
// names the update.
func TestVersionRefusalNamesUpdate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		qr.refuse.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		mb := qr.cl.mailbox(KindShare, "any-token", 0, true)
		defer mb.Close()
		if _, err := mb.Recv(ctx); !errors.Is(err, ErrUpdate) || !strings.Contains(err.Error(), "update") {
			t.Fatalf("the relay's version refusal: %v, want ErrUpdate naming the update", err)
		}
	})
}

// TestWebSocketOnlyLast: while QUIC or the HTTPS stream carries the
// share, WebSocket is never tried.
func TestWebSocketOnlyLast(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		udp  bool
	}{{"quic", true}, {"https-stream", false}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				qr := newQUICRelay(t, tc.udp)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				s, r, _, _ := shareConns(t, ctx, qr.cl)
				transfer(t, ctx, s, r, 16, nil)
				if w := qr.ws.Load(); w != 0 || qr.quic.Load()+qr.tcp.Load() < 2 {
					t.Fatalf("carriers: %d over WebSocket, %d over QUIC, %d over TCP; want none over WebSocket", w, qr.quic.Load(), qr.tcp.Load())
				}
			})
		})
	}
}

// TestOldRelayStrippedFallsToWebSocket: a relay from before NoticeStripped
// answers a carrier request whose Upgrade a proxy stripped as another
// version (notice update); the share goes over WebSocket, not "update".
func TestOldRelayStrippedFallsToWebSocket(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, false)
		qr.oldStrip.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, _, _ := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 16, nil)
		if qr.ws.Load() == 0 {
			t.Fatal("the share never tried WebSocket after the update answer")
		}
	})
}

// pipeBufferingProxy is bufferingProxy in front of to (a carrierRelay's
// client) over in-memory pipes, for a synctest bubble: a Client of its
// own, the ladder's (no Dial).
func pipeBufferingProxy(t *testing.T, to *Client) *Client {
	t.Helper()
	u, _ := url.Parse(to.Base)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = to.HTTP.Transport
	rp.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode == http.StatusSwitchingProtocols {
			return nil
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(b))
		return err
	}
	ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			r.Header.Del("Upgrade")
			r.Header.Del("Connection")
		}
		rp.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &Client{Base: "http://proxy", HTTP: &http.Client{Transport: &http.Transport{DialContext: ln.dial, DisableKeepAlives: true}}}
}
