// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm

// Package websocket is nf1's relayed dial from a browser (js/wasm): the
// relay's nf1 WebSocket (relaycore frontend/connect nf1ws.go) as the
// session's transport, client/nf1's handshake over it.
package websocket

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nf1/internal/jsconn"
)

// ErrReset is an open session the relay reset (close 1011): its other end
// reset it, or the relay lost that end. A session's error matches it with
// errors.Is.
var ErrReset = jsconn.ErrReset

// wsMaxMessage is the largest message Dial writes (the relay's
// frame bound; relay/browser's wsMax).
const wsMaxMessage = 1 << 20

// Dial opens addr's relayed session from a browser: a WebSocket to wsURL,
// the relay's nf1 WebSocket (wss://<addr.Relay>/nf1/v1, subprotocol
// nf1.v1), the rid as its first message, then nf1.Handshake. Its errors
// are nf1.Handshake's, or the WebSocket's close (a jsconn close error: the
// relay's refusal code). The conn has TakesDirect() bool and TakesBrowser() bool too. ctx bounds the open (nf1.HandshakeTimeout without
// a deadline); a cancel closes the WebSocket. The returned conn has
// Reset() error: it closes the WebSocket under the TLS, no close_notify.
// first (nil: none) are the session's first bytes, sent right behind the
// proof (nf1.ClientTLSFirst).
func Dial(ctx context.Context, addr capaddr.Address, wsURL string, first []byte) (c net.Conn, err error) {
	defer func() {
		if r := recover(); r != nil { // the WebSocket constructor threw (a bad URL, a CSP refusal)
			c, err = nil, fmt.Errorf("nf1: websocket %s: %v", wsURL, r)
		}
	}()
	raw := jsconn.Open(ctx, wsURL, wsMaxMessage)
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	d, ok := ctx.Deadline()
	if !ok {
		d = time.Now().Add(nf1.HandshakeTimeout)
	}
	_ = raw.SetDeadline(d)
	if _, err := raw.Write(addr.RID[:]); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// nf1.Handshake's steps, the ClientHello behind the rid: a round trip to
	// the address's agent sooner. No framing here: a session of an anonymous
	// address could never leave the relay, and is refused.
	early := nf1.EarlyAnswer(raw, addr, false, func() error { return nil })
	tc, err := nf1.ClientTLSFirst(ctx, early, addr, first)
	if e := early.Err(); e != nil {
		err = e
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	hints := early.Hints()
	if !stop() {
		_ = raw.Close()
		return nil, ctx.Err()
	}
	return wsConn{tc, raw, nf1.TakesDirect(hints), nf1.TakesBrowser(hints)}, nil
}

// wsConn is a browser's nf1 session: TLS over its WebSocket.
type wsConn struct {
	net.Conn
	raw     *jsconn.Conn
	direct  bool
	browser bool
}

// TakesBrowser: the address's answer said its agent takes a browser's
// direct path (nf1.HintBrowser: nf1/visitor).
func (c wsConn) TakesBrowser() bool { return c.browser }

// TakesDirect: the address's answer said its agent takes direct paths
// (nf1.HintDirect); a sender that keeps its share on the relay
// (--relay-only) serves an address without it.
func (c wsConn) TakesDirect() bool { return c.direct }

// Reset ends the session with no close_notify (no clean end at the peer).
func (c wsConn) Reset() error { return c.raw.Close() }
