// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A stream on a direct connection starts with its session's OPEN, which
// acceptDirect reads within the bound of every first read of a session
// (e2eeHeaderTimeout).

// TestHostileDirectStreamWithoutOpenIsBounded: streams that never send
// their OPEN must be reset within a bound, not held for ten minutes.
func TestHostileDirectStreamWithoutOpenIsBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newDirectRig(t, DirectOn, rigMem)
		_, _, events := r.session(t)
		waitPath(t, events, PathDirect)
		p := r.d.pair("web", "web")

		const streams = 1000
		var ended atomic.Int32
		var sts []interface{ Reset() error }
		for i := range streams {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			st, err := r.d.node.Open(ctx, p.key, nil)
			cancel()
			if err != nil {
				t.Fatalf("stream %d on the direct connection: %v", i, err)
			}
			sts = append(sts, st)
			go func() { // the agent's reset (or end) of a stream with no OPEN
				var b [1]byte
				_, _ = st.Read(b[:])
				ended.Add(1)
			}()
		}
		const waited = 10 * time.Minute
		pause(waited)
		synctest.Wait()
		if n := ended.Load(); n < streams {
			t.Errorf("%d of %d streams that sent no OPEN are still open at the agent after %v, each with a goroutine in acceptDirect (the header bound elsewhere: %v)",
				streams-n, streams, waited, e2eeHeaderTimeout)
		}
		// The connection's end, not a reset of each stream: quiclink holds a
		// mutex across its control stream's write, and a thousand resets
		// waiting for it stop the bubble's clock.
		p.mu.Lock()
		q := p.q
		p.mu.Unlock()
		if q != nil {
			_ = q.CloseWithError(0, "the test's end")
		}
		synctest.Wait()
		for _, st := range sts { // a quiclink session counts until its end: the Node's Drain waits for it
			_ = st.Reset()
		}
	})
}

// The bound on a stream's OPEN ends with the OPEN: a session quiet for most
// of its machine's certificate (an hour here) on its direct connection, as
// ssh or a database's pool is, still answers there.
func TestQuietDirectSessionGoesOn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newDirectRig(t, DirectOn, rigMem)
		_, tc, events := r.session(t)
		waitPath(t, events, PathDirect)
		for range 2 {
			pause(25 * time.Minute)
			if _, err := tc.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 4)
			if _, err := io.ReadFull(tc, got); err != nil || string(got) != "ping" {
				t.Fatalf("the echo after a quiet spell: %q, %v", got, err)
			}
		}
		select {
		case e := <-events:
			t.Errorf("the quiet session left its direct path: %+v", e)
		default:
		}
	})
}
