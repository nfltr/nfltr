// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package anonshare

import (
	"context"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/nfltr/nfltr/relay/client/askfirst"
)

// inBrowser: this build runs in a browser (js/wasm): the client keeps
// fetch (h1Client).
const inBrowser = true

// wsDialOptions: in a browser the WebSocket is the browser's, which sets
// no header: the token (or the claim) rides as a subprotocol only (CarrierToken).
func wsDialOptions(_ *Client, tok, claim string, protos []string) *websocket.DialOptions {
	if claim != "" {
		return &websocket.DialOptions{Subprotocols: append(protos, claimProto+claim)}
	}
	return &websocket.DialOptions{Subprotocols: append(protos, tokenProto+tok)}
}

// wsOpen dials a WebSocket for at most Abandon, the longest an end goes
// without a carrier: a browser waits minutes for one nobody answers (a
// network that is up with nothing behind it: Chromium 4), and the mailbox
// gives a broken carrier up only between two dials.
func wsOpen(ctx context.Context, url string, o *websocket.DialOptions) (*websocket.Conn, *http.Response, error) {
	return wsOpenWithin(ctx, Abandon, url, o)
}

// wsOpenWithin is wsOpen for at most d. A socket it gave up on that opens
// later is closed at once, else the relay would take it for the end's
// newer carrier. websocket.Dial closes none itself when its context ends:
// its close code (1008) is one a browser refuses.
func wsOpenWithin(ctx context.Context, d time.Duration, url string, o *websocket.DialOptions) (*websocket.Conn, *http.Response, error) {
	type answer struct {
		ws   *websocket.Conn
		resp *http.Response
		err  error
	}
	ch := make(chan answer, 1)
	within, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	go func() {
		if askfirst.Relay(within, url); within.Err() != nil {
			ch <- answer{err: within.Err()}
			return
		}
		ws, resp, err := websocket.Dial(context.WithoutCancel(ctx), url, o)
		ch <- answer{ws, resp, err}
	}()
	select {
	case a := <-ch:
		return a.ws, a.resp, a.err
	case <-within.Done():
		go func() {
			if a := <-ch; a.err == nil {
				_ = a.ws.Close(websocket.StatusNormalClosure, "")
			}
		}()
		return nil, nil, within.Err()
	}
}
