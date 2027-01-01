// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// slowEnd is a session whose clean end the sender acknowledges after took.
type slowEnd struct {
	net.Conn
	took time.Duration
}

func (c slowEnd) Close() error { time.Sleep(c.took); return nil } //realclock: the bubble's clock
func (slowEnd) Reset() error   { return nil }

// TestKeptReceiveWaitsForNoOtherSessionsEnd: a receive over several
// sessions waits for a session's clean end only until it kept its files:
// the end goes on in the background, and its dialer waits for it.
func TestKeptReceiveWaitsForNoOtherSessionsEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e, ends := newEnv(), &receiveEnd{kept: make(chan struct{})}
		session := func(took time.Duration) *watchedSession {
			c := slowEnd{took: took}
			return &watchedSession{Conn: c, c: c, end: ends}
		}
		start := time.Now()
		if err := session(time.Second).Close(); err != nil || time.Since(start) != time.Second {
			t.Fatalf("a session's end before the receive kept its files: %v after %v, want nil after 1s", err, time.Since(start))
		}
		start = time.Now()
		time.AfterFunc(100*time.Millisecond, func() { session(0).leave(e) })
		if err := session(15 * time.Second).Close(); err != nil || time.Since(start) != 100*time.Millisecond {
			t.Errorf("the end returned %v after %v, want nil once the receive kept its files (100ms)", err, time.Since(start))
		}
		ends.closing.Wait()
		if d := time.Since(start); d != 15*time.Second {
			t.Errorf("the ends in the background were over after %v, want 15s", d)
		}
		e.drains.Wait()
	})
}
