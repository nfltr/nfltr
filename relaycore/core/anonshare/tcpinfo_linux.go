// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// tcpStat reads sc's TCP_INFO (Linux: tcpi_rtt in µs, tcpi_data_segs_out,
// tcpi_total_retrans); false: none.
func tcpStat(sc syscall.Conn) (s pathStat, ok bool) {
	if sc == nil {
		return s, false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return s, false
	}
	_ = rc.Control(func(fd uintptr) {
		ti, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) // #nosec G115 -- a socket's fd fits an int
		if err != nil {
			return
		}
		s = pathStat{srtt: time.Duration(ti.Rtt) * time.Microsecond, segs: uint64(ti.Data_segs_out), retrans: uint64(ti.Total_retrans)}
		ok = true
	})
	return s, ok
}
