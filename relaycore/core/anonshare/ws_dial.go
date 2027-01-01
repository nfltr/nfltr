// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"net/http"

	"github.com/coder/websocket"
)

// inBrowser: this build does not run in a browser (h1Client).
const inBrowser = false

// wsDialOptions: the Client's HTTP/1.1 transport, the token as the bearer
// and as a subprotocol (a relay route reads either, CarrierToken); a claim
// ("": none) in the token's place as a subprotocol only.
func wsDialOptions(c *Client, tok, claim string, protos []string) *websocket.DialOptions {
	if claim != "" {
		return &websocket.DialOptions{HTTPClient: c.carrierHTTP(), Subprotocols: append(protos, claimProto+claim)}
	}
	return &websocket.DialOptions{
		HTTPClient:   c.carrierHTTP(),
		HTTPHeader:   http.Header{"Authorization": {"Bearer " + tok}},
		Subprotocols: append(protos, tokenProto+tok),
	}
}

// wsOpen dials a WebSocket; the transport's own bounds end a dial nobody
// answers.
func wsOpen(ctx context.Context, url string, o *websocket.DialOptions) (*websocket.Conn, *http.Response, error) {
	return websocket.Dial(ctx, url, o)
}
