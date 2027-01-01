// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package localendpoint

import "net"

// Dial connects to the endpoint spec names.
func Dial(spec string) (net.Conn, error) {
	kind, addr, err := Parse(spec)
	if err != nil {
		return nil, err
	}
	switch kind {
	case Unix:
		return net.Dial("unix", addr)
	case Pipe:
		return dialPipe(addr)
	}
	return net.Dial("tcp", addr)
}
