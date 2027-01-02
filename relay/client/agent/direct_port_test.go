// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net"
	"testing"
)

// TestDirectSocketTakesNoPortHeldOnIPv4: on macOS a socket could get a port
// that another program holds for IPv4 alone, which then got every answer
// over IPv4: no direct path and no QUIC until the program started again.
func TestDirectSocketTakesNoPortHeldOnIPv4(t *testing.T) {
	t.Parallel()
	held := map[int]bool{}
	for range 500 {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		held[c.LocalAddr().(*net.UDPAddr).Port] = true
	}
	for range 300 {
		e, err := newDirectEndpoint(nil)
		if err != nil {
			t.Fatal(err)
		}
		port := e.pc.LocalAddr().(*net.UDPAddr).Port
		_ = e.Close()
		if held[port] {
			t.Fatalf("the endpoint's socket is on port %d, which another holds for IPv4", port)
		}
	}
}
