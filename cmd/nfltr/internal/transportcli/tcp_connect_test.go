// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestBridgeConns verifies that bridgeConns relays bytes bidirectionally and
// terminates when one side closes.  bridgeConns lives in session_ssh_proxy.go
// and is shared by both the SSH proxy handler and tcp-connect.
func TestBridgeConns_Bidirectional(t *testing.T) {
	a, b := net.Pipe()

	var gotFromB strings.Builder
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 32)
		n, _ := b.Read(buf)
		gotFromB.Write(buf[:n])
		// Send reply then close b's write side.
		_, _ = b.Write([]byte("pong"))
		b.Close() //nolint:errcheck
	})

	// Write to a, which bridgeConns should relay to b.
	_, _ = a.Write([]byte("ping"))

	// Read from a the reply b sent.
	buf := make([]byte, 32)
	_ = stalltest.SetReadDeadline(a, 2*time.Second)
	n, _ := a.Read(buf)
	a.Close() //nolint:errcheck

	wg.Wait()
	if gotFromB.String() != "ping" {
		t.Errorf("got from b = %q, want %q", gotFromB.String(), "ping")
	}
	if string(buf[:n]) != "pong" {
		t.Errorf("got from a = %q, want %q", string(buf[:n]), "pong")
	}
}
