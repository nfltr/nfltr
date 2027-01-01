// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// A relay restart drops every long-lived connection at once. A client whose
// connection was stable redials on a short jittered schedule instead of its
// full initial wait (5 s for workers and nodes, then 10 s, 20 s, 30 s): the
// relay is typically back within seconds, and the reconnect gates task
// resume. Found by the relay-restart soak (workers back p50 8.7 s, p95 31 s).
func TestRetryLoopRedialsFastAfterAStableConnectionDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		orig := RetryLoopStableConnectionAfter
		RetryLoopStableConnectionAfter = 20 * time.Millisecond
		defer func() { RetryLoopStableConnectionAfter = orig }()
		log.SetOutput(io.Discard)
		defer log.SetOutput(os.Stderr)

		relayDown := errors.New("connection refused")
		calls := 0
		start := time.Now()
		err := RetryLoop(context.Background(), 5*time.Second, func(context.Context) error {
			calls++
			switch calls {
			case 1:
				time.Sleep(30 * time.Millisecond) // a stable connection
				return errors.New("transport is closing")
			case 2, 3:
				return relayDown // relay still restarting
			default:
				return nil
			}
		})
		if err != nil {
			t.Fatalf("RetryLoop: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("reconnected after %v, want the fast schedule (well under the 5 s initial wait)", elapsed)
		}
	})
}

// A client that just started (a node-launched worker) has not yet held a
// stable connection; a relay restart moments after it connected must not
// push it onto the slow schedule. Found by the restart soak: a launched
// worker whose connection lived under RetryLoopStableConnectionAfter came
// back 18 s after the relay.
func TestRetryLoopRedialsFastRightAfterStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log.SetOutput(io.Discard)
		defer log.SetOutput(os.Stderr)

		calls := 0
		start := time.Now()
		err := RetryLoop(context.Background(), 5*time.Second, func(context.Context) error {
			calls++
			if calls <= 3 {
				return errors.New("transport is closing")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("RetryLoop: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("reconnected after %v, want the fast schedule right after start", elapsed)
		}
	})
}

// Fast redials are jittered so a fleet does not redial in lockstep, and
// never shorter than the base nor longer than the cap plus jitter.
func TestFastReconnectDelayIsJitteredAndBounded(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 200 {
		d := FastReconnectDelay(1, 5*time.Second)
		if d < fastReconnectBase || d > fastReconnectBase*3/2 {
			t.Fatalf("first delay %v outside [%v, %v]", d, fastReconnectBase, fastReconnectBase*3/2)
		}
		seen[d] = true
		if d := FastReconnectDelay(20, 5*time.Second); d < fastReconnectMax || d > fastReconnectMax*3/2 {
			t.Fatalf("capped delay %v outside [%v, %v]", d, fastReconnectMax, fastReconnectMax*3/2)
		}
	}
	if len(seen) < 10 {
		t.Fatalf("only %d distinct delays in 200 draws, want jitter", len(seen))
	}
	if d := FastReconnectDelay(1, 100*time.Millisecond); d > 150*time.Millisecond {
		t.Fatalf("delay %v exceeds a smaller initial wait", d)
	}
	if d := FastReconnectDelay(1, 0); d < fastReconnectBase {
		t.Fatalf("delay %v with no initial wait, want at least the base (no spin)", d)
	}
}

func TestCountdownWaitHonoursSubSecondWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if err := CountdownWait(context.Background(), 300*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed < 250*time.Millisecond {
			t.Fatalf("waited %v, want ~300ms", elapsed)
		}
	})
}
