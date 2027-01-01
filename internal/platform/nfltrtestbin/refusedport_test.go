// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfltrtestbin

import (
	"errors"
	"net"
	"runtime"
	"strconv"
	"syscall"
	"testing"
)

// A refused port refuses connections, and no other listener gets it, for
// the test's life (seen in a probed free port given to a
// dial target got taken, and the "refused" dial was answered).
func TestRefusedPortStaysRefused(t *testing.T) {
	addr := "127.0.0.1:" + strconv.Itoa(RefusedPort(t))
	if c, err := net.Dial("tcp", addr); err == nil {
		_ = c.Close()
		t.Fatalf("dial %s connected, want refused", addr)
	} else if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial %s: %v, want connection refused", addr, err)
	}
	// Linux refuses even an explicit bind; macOS lets a SO_REUSEADDR bind
	// (Go's Listen) share a connected socket's port, but neither kernel
	// hands a port in use to a Listen(":0"), which is what took the probed one.
	if runtime.GOOS == "linux" {
		if ln, err := net.Listen("tcp", addr); err == nil {
			_ = ln.Close()
			t.Fatalf("listen %s succeeded: the port is not held", addr)
		}
	}
}
