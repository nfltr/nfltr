// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"os"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/internal/platform/leakcheck"
)

// overWS: the suite runs over the WebSocket carrier.
var overWS bool

// TestMain fails the package when its tests leave goroutines running (on
// js/wasm the runtime's own event goroutine, runtime.handleEvent, stays).
// ANONSHARE_CARRIER=ws runs the suite over the WebSocket carrier (make
// test-anon-ws).
func TestMain(m *testing.M) {
	if overWS = os.Getenv("ANONSHARE_CARRIER") == "ws"; overWS {
		dialDefault = DialWebSocket
	}
	os.Exit(leakcheck.RunFunc(func() int {
		return m.Run()
	}, "runtime.handleEvent"))
}

// sweepAtCleanup, called as rv is made (so it runs after the test's own
// cleanups, the parties gone), has a synctest bubble's relay end every
// session left as its sweeps would (a carrier waiting on a session whose
// parties left ends only then), then runs the bubble 5 s more for the
// parties' QUIC drains (drainNode's second): the bubble's clock stops
// when its test returns, so nothing may be left waiting on it.
func sweepAtCleanup(t *testing.T, rv *Rendezvous) {
	t.Cleanup(func() {
		sleepIn(3 * Abandon)
		rv.Sweep()
		sleepIn(5 * time.Second)
	})
}
