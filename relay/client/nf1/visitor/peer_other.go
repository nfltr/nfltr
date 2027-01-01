// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !(js && wasm)

package visitor

import (
	"context"
	"net"

	"github.com/nfltr/nfltr/relay/client/capaddr"
)

// browserPeer (not a browser): no connection of its own.
func browserPeer(string, func(), func()) (Peer, error) { return nil, ErrNoDirect }

// browserWS (not a browser): no WebSocket of its own.
func browserWS(context.Context, capaddr.Address) (net.Conn, error) { return nil, ErrNoDirect }
