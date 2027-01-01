// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/nfltr/relay/client/internal/leakcheck"
	"github.com/nfltr/nfltr/relay/client/nf1"
)

// closeTestDirect ends a test's direct server as ServiceTable.Close does
// (its stop resets the sessions it holds, then its node and socket close)
// and waits for every session to end: a session whose peer no longer
// answers ends only at its detach bound after the reset, and its
// registerSession goroutine must not outlive the test.
func closeTestDirect(d *directServer) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d.stop(ctx)
	d.drain(ctx)
	for _, s := range d.liveSessions() {
		<-s.c.Done()
	}
}

// TestDirectTableCleanupEndsItsSessions: the test tables'
// cleanups drained the node and closed the socket but never stopped the
// server, so a session whose peer no longer answered (a client torn down
// before its end reached the agent, as a loaded CI machine does) outlived the
// test by its detach bound: leakcheck failed on registerSession's
// goroutine. A test table's cleanup ends every session it holds.
func TestDirectTableCleanupEndsItsSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		var s *pathswitch.Conn
		var dead net.Conn
		// Registered before the table's cleanup, so it runs after it, as
		// the test's end after a subtest's.
		t.Cleanup(func() {
			defer dead.Close() //nolint:errcheck
			ctx, cancel := context.WithTimeout(context.Background(), leakcheck.Wait)
			defer cancel()
			select {
			case <-s.Done():
			case <-ctx.Done():
				t.Errorf("the table's session still runs %v after its test ended", leakcheck.Wait)
			}
		})
		lis, _, err := nf1.Mint("relay.example")
		if err != nil {
			t.Fatal(err)
		}
		table := nf1TableOn(t, lis, memEchoTarget, DirectOn, newMemHost())
		var sc net.Conn
		sc, dead = net.Pipe()
		go func() { _, _ = io.Copy(io.Discard, dead) }() // the path delivers; the peer never answers
		s = pathswitch.Server(pathStream{Conn: sc}, PathRelayed, pathswitch.Config{Detach: 100 * time.Millisecond})
		table.direct.registerSession(&directSession{c: s})
	})
}
