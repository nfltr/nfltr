// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// readTCP reads sc's TCP_CONNECTION_INFO into l (macOS, iOS: the round trip
// in ms, no lowest one, what arrived in bytes); false: it has none (closed).
func readTCP(sc syscall.Conn, l *PathLeg) (ok bool) {
	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	_ = rc.Control(func(fd uintptr) {
		ti, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO) // #nosec G115 -- a socket's fd fits an int
		if err != nil {
			return
		}
		l.RTT = time.Duration(ti.Srtt) * time.Millisecond
		l.Sent, l.Resent = ti.Txpackets, ti.Txretransmitpackets
		l.Arrived, l.Late = ti.Rxbytes, ti.Rxoutoforderbytes
		l.carried = ti.Txbytes + ti.Rxbytes
		ok = true
	})
	return ok
}
