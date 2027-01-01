// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package anonshare

import "net"

// limitUnsent: Linux only (the relay hosts); elsewhere the send buffer's
// own size bounds what a stalled party costs.
func limitUnsent(net.Conn) {}
