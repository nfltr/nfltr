// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package readahead

import (
	"net"
	"os"
	"syscall"
	"testing"
)

// unixPair is a connected unix socket pair, c wrapped by New: what peer
// writes is queued at c by the time Write returns.
func unixPair(t *testing.T) (c *Conn, peer *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conns := make([]*net.UnixConn, 2)
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "socketpair")
		fc, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = fc.Close() })
		conns[i] = fc.(*net.UnixConn)
		// Room for a test's bytes (macOS queues 8 KiB by default).
		_ = conns[i].SetReadBuffer(1 << 20)
		_ = conns[i].SetWriteBuffer(1 << 20)
	}
	return New(conns[0]), conns[1]
}
