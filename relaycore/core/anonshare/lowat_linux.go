// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"net"
	"syscall"
)

// tcpNotsentLowat is Linux's TCP_NOTSENT_LOWAT (include/uapi/linux/tcp.h).
const tcpNotsentLowat = 0x19

// limitUnsent sets the carrier's TCP_NOTSENT_LOWAT: a write blocks while
// the socket holds NotsentLowat bytes not yet sent, so a stalled party
// costs the relay that much, not its autotuned send buffer (megabytes).
// The host's net.ipv4.tcp_notsent_lowat does not reach accepted sockets
// on Linux 6.12 (measured: 2.5 MB queued against 196 KiB with the option). Not SO_SNDBUF: that turns
// autotuning off.
func limitUnsent(conn net.Conn) {
	sc := socketOf(conn)
	if sc == nil {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotsentLowat, NotsentLowat) // #nosec G115 -- a socket's fd fits an int
	})
}
