// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package nf1

import "net"

// AbortDirectRequired (js/wasm) resets or closes c: a browser build has no
// relay dial (dial.go), so c is never a link session to abort with the
// relay's reason.
func AbortDirectRequired(c net.Conn) error {
	if v, ok := c.(interface{ Reset() error }); ok {
		return v.Reset()
	}
	return c.Close()
}
