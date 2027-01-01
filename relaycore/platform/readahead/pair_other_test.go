// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package readahead

import (
	"net"
	"testing"
)

func unixPair(t *testing.T) (*Conn, *net.UnixConn) {
	t.Skip("unix: elsewhere a Read passes through")
	return nil, nil
}
