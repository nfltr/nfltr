// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package localendpoint

import "net"

func dialPipe(string) (net.Conn, error) { return nil, errNoPipes }
