// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestNewCarrierDoesNotWaitForADeafOne: a party whose carrier over TLS
// went dead (it reads nothing) and that comes back on a new one is
// answered at once, not after the 5 s crypto/tls waits to say goodbye on
// the dead one.
func TestNewCarrierDoesNotWaitForADeafOne(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, rv := paired(t, NewRendezvous(DefaultLimits, nil))
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ServeCarrier(w, r, rv) })
		const req = "GET /s/v1/carrier HTTP/1.1\r\nHost: relay\r\nConnection: Upgrade\r\nUpgrade: " + CarrierProto + "\r\n\r\n"
		old := stalltest.DeafTLS(t, h, req)
		_ = old.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = io.Copy(io.Discard, old) // its first frames; then it is idle: no write under way that its close would cut
		start := time.Now()
		stalltest.DeafTLS(t, h, req)
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Fatalf("the new carrier waited %v for the dead one", d)
		}
	})
}

// TestWebSocketCarrierOfADeafPeerCloses: the same for the connection under
// a WebSocket carrier. (The library waits for it under a lock, so the
// carrier itself cannot run in a bubble here.)
func TestWebSocketCarrierOfADeafPeerCloses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		took := make(chan time.Duration, 1)
		stalltest.DeafTLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			c, brw, err := hijackHook{w}.Hijack()
			if err != nil {
				t.Error(err)
				took <- 0
				return
			}
			_, _ = brw.WriteString(switched)
			_ = brw.Flush()
			start := time.Now()
			_ = c.Close()
			took <- time.Since(start)
		}), "GET / HTTP/1.1\r\nHost: relay\r\n\r\n")
		if d := <-took; d > 500*time.Millisecond {
			t.Fatalf("the close took %v", d)
		}
	})
}
