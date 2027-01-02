// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package wsconn

import (
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestCloseWithEndsADeafTLSPeer: a WebSocket peer over TLS that reads
// nothing is closed once the close frame's second passed, not after the
// 5 s crypto/tls waits for its own goodbye on top.
func TestCloseWithEndsADeafTLSPeer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		took := make(chan time.Duration, 1)
		stalltest.DeafTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := Upgrade(w, r)
			if err != nil {
				t.Error(err)
				took <- 0
				return
			}
			start := time.Now()
			_ = ws.CloseWith(1000, "bye")
			took <- time.Since(start)
		}), "GET / HTTP/1.1\r\nHost: relay\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
		if d := <-took; d > 1500*time.Millisecond {
			t.Fatalf("the close took %v, want about 1 s", d)
		}
	})
}
