// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// tcpStat reads sc's TCP_CONNECTION_INFO (Darwin: tcpi_srtt in ms,
// tcpi_txpackets, tcpi_txretransmitpackets); false: none.
func tcpStat(sc syscall.Conn) (s pathStat, ok bool) {
	if sc == nil {
		return s, false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return s, false
	}
	_ = rc.Control(func(fd uintptr) {
		ti, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO) // #nosec G115 -- a socket's fd fits an int
		if err != nil {
			return
		}
		s = pathStat{srtt: time.Duration(ti.Srtt) * time.Millisecond, segs: ti.Txpackets, retrans: ti.Txretransmitpackets}
		ok = true
	})
	return s, ok
}
