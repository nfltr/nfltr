// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

// Package askfirst makes a page's first connection to a relay a request, not a
// WebSocket. A relay asks every TLS client for a certificate it need not have,
// and Chrome, which answers "none" for a request, gives up a WebSocket instead
// (close 1006) unless the page already made a request to that host. Everything
// that opens a WebSocket to a relay in a browser calls Relay before.
package askfirst

import (
	"context"
	"net/url"
	"sync"
	"syscall/js"
)

// asked holds the relays (host and port) this page has made a request to.
var asked sync.Map

// Relay makes one plain request to the relay of a wss or https URL (its /healthz, which counts
// for no limit) unless the page has made one, and waits for the answer or ctx's
// end. A failure is the WebSocket's to report. Without TLS it does nothing.
func Relay(ctx context.Context, relayURL string) {
	u, err := url.Parse(relayURL)
	fetch := js.Global().Get("fetch")
	if err != nil || u.Scheme != "wss" && u.Scheme != "https" || !fetch.Truthy() {
		return
	}
	if _, ok := asked.Load(u.Host); ok {
		return
	}
	done := make(chan bool, 1)
	yes := js.FuncOf(func(js.Value, []js.Value) any { done <- true; return nil })
	no := js.FuncOf(func(js.Value, []js.Value) any { done <- false; return nil })
	fetch.Invoke("https://"+u.Host+"/healthz", map[string]any{"mode": "no-cors", "credentials": "omit", "cache": "no-store"}).Call("then", yes, no)
	select {
	case ok := <-done:
		yes.Release()
		no.Release()
		if ok {
			asked.Store(u.Host, true)
		}
	case <-ctx.Done(): // the fetch may still call them
	}
}
