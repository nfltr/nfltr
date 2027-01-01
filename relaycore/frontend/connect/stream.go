// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"net/http"
)

// HTTP2 is the relay HTTP servers' HTTP/2 config. Every tunnel
// of a client shares its one connection, so the receive windows match the
// agents' gRPC ones (4 MiB per stream, 16 MiB per connection) instead of
// net/http's 1 MiB, which would cap a client's uploads at 1 MiB per round
// trip across all of its tunnels.
var HTTP2 = &http.HTTP2Config{
	MaxReceiveBufferPerStream:     4 << 20,
	MaxReceiveBufferPerConnection: 16 << 20,
	MaxReadFrameSize:              streamFrameSize,
}

// streamFrameSize is the largest HTTP/2 DATA frame the relay and
// tcp-connect accept from each other (net/http's default is 16 KiB). The
// TLS record is 16 KiB either way, but a 16 KiB frame plus its 9-byte
// header takes two records, and every record is a write syscall; larger
// frames also mean fewer body reads, each of which costs a WINDOW_UPDATE
// write back.
const streamFrameSize = 256 << 10
