// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/nfltr/link"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/internal/platform/wsconn"
)

// TestWSCloseCode: a browser's session ends with the close code of the
// CLI's exit for the same refusal (nf1.Dial's answerErr): not served 4003,
// balance 4009, any other reason 4004 with it in the reason, link's own
// refusals (draining, no route) 1013, an abort after the open 1011.
func TestWSCloseCode(t *testing.T) {
	t.Parallel()
	r := dataplane.Refusal
	for _, tc := range []struct {
		a    *link.Abort
		code uint16
	}{
		{r(relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE, "x"), 4003},
		{r(relayv1.ErrorReason_ERROR_REASON_AGENT_NOT_FOUND, "x"), 4003},
		{r(relayv1.ErrorReason_ERROR_REASON_UNKNOWN_SERVICE, "x"), 4003},
		{r(relayv1.ErrorReason_ERROR_REASON_BALANCE_EXHAUSTED, "x"), 4009},
		{r(relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, "x"), 4004},
		{r(relayv1.ErrorReason_ERROR_REASON_RELAY_DRAINING, "x"), 4004},
		{&link.Abort{Refused: true, Code: link.CodeDraining}, 1013},
		{&link.Abort{Refused: true, Code: link.CodeNoRoute}, 1013},
		{&link.Abort{Code: dataplane.AbortCode(relayv1.ErrorReason_ERROR_REASON_AGENT_OFFLINE)}, 1011},
	} {
		if code, _ := wsCloseCode(tc.a); code != tc.code {
			t.Errorf("%+v: %d, want %d", tc.a, code, tc.code)
		}
	}
	if _, reason := wsCloseCode(r(relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, "over")); reason != "ERROR_REASON_LIMIT_EXCEEDED: over" {
		t.Errorf("reason %q", reason)
	}
}

// wireConn is the relay's connection to a browser; onWire runs inside the
// Write that completes its first size bytes, before the relay's write of
// them returns: the earliest moment the browser's credit can come back.
type wireConn struct {
	net.Conn
	size   int64
	sent   atomic.Int64
	onWire func()
}

func (c *wireConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if was := c.sent.Add(int64(n)) - int64(n); was < c.size && was+int64(n) >= c.size {
		c.onWire()
	}
	return n, err
}

type wireListener struct {
	net.Listener
	wrap func(net.Conn) net.Conn
}

func (l wireListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.wrap(c), nil
}

// TestWSCreditBeforeTheWriteReturns: a browser's credit for a message may
// reach the relay before the relay's write of that message returns, so
// the message has left the window by the time it is on the wire: its
// credit then fills the window and never passes it (a credit beyond the
// window is close 1002, which ended a transfer that was in order).
func TestWSCreditBeforeTheWriteReturns(t *testing.T) {
	t.Parallel()
	const size = 1 << 20
	var sess atomic.Pointer[wsSession]
	left := make(chan int64, 1) // the window when the message was on the wire
	wrote := make(chan error, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wsconn.Upgrade(w, r)
		if err != nil {
			wrote <- err
			return
		}
		s := newWSSession(c, 0)
		sess.Store(s)
		_, err = s.Write(make([]byte, size))
		wrote <- err
	}))
	srv.Listener = wireListener{srv.Listener, func(c net.Conn) net.Conn {
		// The upgrade's answer is written before the session exists: the
		// first size bytes end inside the message.
		return &wireConn{Conn: c, size: size, onWire: func() {
			if s := sess.Load(); s != nil {
				left <- s.credit.Load()
			}
		}}
	}}
	srv.Start()
	defer srv.Close()
	nc, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close() //nolint:errcheck
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	for k, v := range map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13"} {
		req.Header.Set(k, v)
	}
	if err := req.Write(nc); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, req)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	go io.Copy(io.Discard, br) //nolint:errcheck // the browser reads on
	if err := <-wrote; err != nil {
		t.Fatalf("the relay's write: %v", err)
	}
	select {
	case got := <-left:
		if got+size > wsWindow {
			t.Fatalf("with the message on the wire the window is %d of %d: its %d-byte credit would pass the window", got, wsWindow, size)
		}
	default:
		t.Fatal("the message's bytes never crossed the connection")
	}
}
