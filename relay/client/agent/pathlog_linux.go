// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// readTCP reads sc's TCP_INFO into l; false: it has none (closed).
func readTCP(sc syscall.Conn, l *PathLeg) (ok bool) {
	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	_ = rc.Control(func(fd uintptr) {
		ti, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) // #nosec G115 -- a socket's fd fits an int
		if err != nil {
			return
		}
		l.RTT, l.MinRTT = time.Duration(ti.Rtt)*time.Microsecond, time.Duration(ti.Min_rtt)*time.Microsecond
		l.Sent, l.Resent = uint64(ti.Data_segs_out), uint64(ti.Total_retrans)
		l.Arrived, l.Late = uint64(ti.Data_segs_in), uint64(ti.Rcv_ooopack)
		l.carried = l.Sent + l.Arrived
		ok = true
	})
	return ok
}
