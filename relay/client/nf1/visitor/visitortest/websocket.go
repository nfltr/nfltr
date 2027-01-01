// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package visitortest

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"strconv"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nf1/internal/jsconn"
	"github.com/nfltr/nfltr/relay/proto/wire/wsframe"
)

// Session is a browser's nf1 session through the relay; Reset cuts it.
type Session interface {
	net.Conn
	Reset() error
}

// OpenRelayed opens addr's session as websocket.Dial does in a browser, on a
// connection dial makes to the relay.
func OpenRelayed(ctx context.Context, dial func(context.Context, string) (net.Conn, error), addr capaddr.Address, first []byte) (Session, error) {
	ws, err := Upgrade(ctx, dial, addr)
	if err == nil {
		_, err = ws.Write(addr.RID[:])
	}
	if err != nil {
		if ws != nil {
			_ = ws.Close()
		}
		return nil, err
	}
	c, err := handshakeFirst(ctx, ws, addr, first)
	if err != nil {
		return nil, err
	}
	return wsSession{c, ws}, nil
}

// handshakeFirst is websocket.Dial's handshake: nf1.Handshake's steps, the
// ClientHello behind the rid, first behind the proof.
func handshakeFirst(ctx context.Context, ws net.Conn, addr capaddr.Address, first []byte) (net.Conn, error) {
	early := nf1.EarlyAnswer(ws, addr, false, func() error { return nil })
	c, err := nf1.ClientTLSFirst(ctx, early, addr, first)
	if e := early.Err(); e != nil {
		err = e
	}
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	return c, nil
}

// Upgrade is a browser's new WebSocket to addr's relay (GET /nf1/v1,
// subprotocol nf1.v1) on a connection dial makes, the rid not yet written.
func Upgrade(ctx context.Context, dial func(context.Context, string) (net.Conn, error), addr capaddr.Address) (net.Conn, error) {
	nc, err := dial(ctx, addr.Relay)
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr.Relay+"/nf1/v1", nil)
	for k, v := range map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
		"Sec-WebSocket-Version": "13", "Sec-WebSocket-Protocol": "nf1.v1", "Origin": "https://ferry.test"} {
		req.Header.Set(k, v)
	}
	br := bufio.NewReader(nc)
	err = req.Write(nc)
	var resp *http.Response
	if err == nil {
		resp, err = http.ReadResponse(br, req)
	}
	if err == nil && resp.StatusCode != http.StatusSwitchingProtocols {
		err = fmt.Errorf("upgrade: %s", resp.Status)
	}
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return &wsClient{Conn: nc, br: br}, nil
}

// wsSession is websocket.Dial's conn: TLS over the WebSocket; Reset closes
// the WebSocket under it.
type wsSession struct {
	net.Conn
	raw net.Conn
}

func (s wsSession) Reset() error { return s.raw.Close() }

// wsClient is a browser's WebSocket: masked binary messages out, binary
// messages in (a close frame ends the reads), a credit (text, decimal
// bytes) each MiB read, as jsconn credits the relay.
type wsClient struct {
	net.Conn
	br   *bufio.Reader
	mr   wsframe.MessageReader
	buf  []byte
	owed int // bytes read, not yet credited
}

func (c *wsClient) Write(p []byte) (int, error) {
	if err := c.send(0x2, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsClient) send(op byte, p []byte) error {
	var key [4]byte
	_, _ = rand.Read(key[:])
	_, err := c.Conn.Write(wsframe.AppendFrame(nil, op, p, &key))
	return err
}

func (c *wsClient) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		op, msg, err := c.mr.ReadMessage(c.br, 1<<20)
		switch {
		case err != nil:
			return 0, err
		case op == 0x8:
			if len(msg) >= 2 { // the relay's close code and reason name why
				return 0, &jsconn.CloseError{Code: int(binary.BigEndian.Uint16(msg)), Reason: string(msg[2:])}
			}
			return 0, net.ErrClosed
		case op == 0x2:
			c.buf = msg
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	if c.owed += n; c.owed >= 1<<20 {
		_ = c.send(0x1, []byte(strconv.Itoa(c.owed)))
		c.owed = 0
	}
	return n, nil
}
