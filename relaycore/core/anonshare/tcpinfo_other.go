// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package anonshare

import "syscall"

// tcpStat: no TCP_INFO read here (Windows' SIO_TCP_INFO not yet); a Select
// carrier migrates unmeasured (selectLoop), as the race would take QUIC.
func tcpStat(syscall.Conn) (pathStat, bool) { return pathStat{}, false }
