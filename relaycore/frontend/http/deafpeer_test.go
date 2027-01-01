// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package httpingress

import (
	"log/slog"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/pb"
)

// TestBridgeLeavesADeafVisitorAtItsTimeout: a visitor over TLS that
// upgraded and then reads nothing is given up at the write's timeout, and
// the agent's side is told then, not after the 5 s crypto/tls waits for
// its goodbye.
func TestBridgeLeavesADeafVisitorAtItsTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const timeout = 2 * time.Second
		took := make(chan time.Duration, 1)
		stalltest.DeafTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, start := newUpgradeRequest(r), time.Now()
			go func() { _, _ = u.visitor.Read(make([]byte, 1)) }()
			first := &pb.HTTPProxyResponse{Response: &pb.HTTPResponse{Payload: make([]byte, 1<<10)}}
			if (&proxy{}).bridge(w, r, u, first, nil, nil, r.Context(), nil, timeout, "agent", "txn", slog.New(slog.DiscardHandler)) {
				t.Error("the agent ended the bridge")
			}
			took <- time.Since(start)
			u.close()
		}), "GET / HTTP/1.1\r\nHost: relay\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
		if d := <-took; d < timeout || d > timeout+500*time.Millisecond {
			t.Fatalf("the bridge ended after %v, want its %v timeout", d, timeout)
		}
	})
}
