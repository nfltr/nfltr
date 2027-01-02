// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anoncli

import (
	"context"
	"io"
	"net/http"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// carrierDial (nil): anonshare's default, the Upgrade carrier.
var carrierDial func(ctx context.Context, c *anonshare.Client, kind anonshare.Kind, tok string) (io.ReadWriteCloser, bool, error)

// relayHTTP is the pinned (PinRelay) client.
func relayHTTP(e *env) *http.Client { return e.trust.Load().http }

// listPin is the identity key pin of the relay at host as the held (or
// built-in) list names it ("": a relay on neither, trusted as PinRelay
// says): the share client sends nothing on a connection the relay has not
// proved that key on (anonshare.Client.Pin; spec/RelayList.tla Dial).
func listPin(e *env, host string) string {
	if r, ok := e.pinFor(host); ok {
		return r.Pin
	}
	return ""
}
