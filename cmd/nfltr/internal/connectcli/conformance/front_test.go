// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestFrontResetsWhileRelayDown: once the relay a front follows exits, a
// connection to the front is reset; it never reaches the listener that
// took the relay's old port next (another test's, in a parallel run).
func TestFrontResetsWhileRelayDown(t *testing.T) {
	t.Parallel()
	next, err := net.Listen("tcp", "127.0.0.1:0") // the old port's next owner
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = next.Close() })
	relay := &proc{done: make(chan struct{})}
	f := newFront(t)
	f.follow(relay, next.Addr().(*net.TCPAddr).Port)
	close(relay.done) // the relay exits
	waitUntil(t, 10*time.Second, func() bool { return f.to.Load() == 0 })

	// Reset: the dial itself (the reset can come first) or the first read.
	if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(f.port())); err == nil {
		defer c.Close()
		_ = stalltest.SetReadDeadline(c, 10*time.Second)
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("the front's connection stayed open with the relay down")
		}
	}
	_ = next.(*net.TCPListener).SetDeadline(time.Now().Add(200 * time.Millisecond))
	if s, err := next.Accept(); err == nil {
		_ = s.Close()
		t.Fatal("the front piped to the exited relay's port")
	}
}
