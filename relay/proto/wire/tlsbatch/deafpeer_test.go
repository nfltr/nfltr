// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tlsbatch

import (
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// TestCloseOfADeafPeer: a peer that reads nothing (its host gone, or
// stuck) leaves the TLS goodbye no room, and crypto/tls waits 5 s for it.
// Close does not hold its caller that long, on either side.
func TestCloseOfADeafPeer(t *testing.T) {
	t.Parallel()
	for _, side := range []string{"server", "client"} {
		t.Run(side, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srvNC, cliNC := net.Pipe()
				var c net.Conn
				sc, _, cc := pairOver(t, srvNC, cliNC)
				if c = sc; side == "client" {
					c = cc
				}
				start := time.Now()
				_ = c.Close()
				if d := time.Since(start); d > closeWait {
					t.Fatalf("Close took %v, want at most %v", d, closeWait)
				}
			})
		})
	}
}
