// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js

package anonshare

import (
	"context"
	"errors"
	"net/http"
	"syscall/js"
	"testing"
	"time"
)

// TestCarrierHTTPKeepsFetch (make test-anon-ws, js/wasm under Node): in a
// browser the client's opens and claims go out on fetch. Go's js/wasm
// Transport takes fetch only without a dialer of its own; with one it
// dials sockets a page does not have ("the relay could not be reached").
func TestCarrierHTTPKeepsFetch(t *testing.T) {
	t.Parallel()
	for _, hc := range []*http.Client{nil, {Transport: http.DefaultTransport.(*http.Transport).Clone()}} {
		h := (&Client{HTTP: hc}).carrierHTTP()
		tr, _ := h.Transport.(*http.Transport)
		if h.Transport == nil {
			tr = http.DefaultTransport.(*http.Transport)
		}
		if tr == nil || tr.DialContext != nil || tr.DialTLSContext != nil || tr.Dial != nil || tr.DialTLS != nil {
			t.Fatalf("client %v: carrier transport %T has a dialer: not fetch", hc, h.Transport)
		}
	}
}

// TestBrowserDialGivesUp: a WebSocket nobody answers (a dead network) ends
// the dial at its bound, not when the browser gives up minutes later, and
// one that opens after that is closed with a code a browser takes.
func TestBrowserDialGivesUp(t *testing.T) {
	//serial: replaces the process's WebSocket
	real := js.Global().Get("WebSocket")
	defer js.Global().Set("WebSocket", real)
	js.Global().Set("WebSocket", js.Global().Get("Function").New(`return class extends EventTarget {
		constructor() { super(); globalThis.__ws = this; this.closed = new Promise((r) => { this.done = r; }); }
		close(code) {
			this.done(code);
			if (code !== 1000 && !(code >= 3000 && code <= 4999)) throw new DOMException("code " + code, "InvalidAccessError");
			this.dispatchEvent(Object.assign(new Event("close"), { code, reason: "", wasClean: true }));
		}
	}`).Invoke())
	if _, _, err := wsOpenWithin(context.Background(), 20*time.Millisecond, "ws://relay.test/s", wsDialOptions(nil, "tok", "", wsProtos(false))); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a dial nobody answers: %v, want its bound", err)
	}
	ws := js.Global().Get("__ws")
	code := make(chan int, 1)
	got := js.FuncOf(func(_ js.Value, a []js.Value) any { code <- a[0].Int(); return nil })
	defer got.Release()
	ws.Get("closed").Call("then", got)
	ws.Call("dispatchEvent", js.Global().Get("Event").New("open"))
	if c := <-code; c != 1000 {
		t.Fatalf("the late socket closed with %d, want 1000", c)
	}
}
