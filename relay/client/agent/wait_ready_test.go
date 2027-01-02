// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/grpcclient"
)

// TestRedialWaitEndsWhenTheRelayIsBack: the wait between two connect
// attempts ends once the connection reaches the relay, however long the
// redial delay: past an outage's first minute that delay grows to
// --retry-wait (and was up to a minute between rounds of attempts), so the
// agent came back that much after its relay.
func TestRedialWaitEndsWhenTheRelayIsBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := &relayNet{} // the relay is down
		conn, err := grpcclient.NewClientConn(false, "127.0.0.1", 9090, grpcclient.WithDialTCP(n.dial))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close() //nolint:errcheck

		go func() {
			bubbleSleep(500 * time.Millisecond)
			t.Cleanup(startMemRelay(n, &fakeRelay{connected: make(chan struct{}, 1)}))
		}()
		start := time.Now()
		waitRedial(context.Background(), conn, 10*time.Second)
		if took := time.Since(start); took > 2500*time.Millisecond {
			t.Fatalf("waited %s for a relay back after 0.5 s; want the wait to end when it is reached", took.Truncate(time.Millisecond))
		}

		// A connection that is up waits the whole delay: the relay refused
		// the attempt, it did not go away.
		start = time.Now()
		waitRedial(context.Background(), conn, 300*time.Millisecond)
		if took := time.Since(start); took < 300*time.Millisecond {
			t.Fatalf("a ready connection waited %s; want the full 300ms", took)
		}
	})
}
