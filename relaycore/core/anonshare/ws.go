// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/nfltr/nfltr/relay/proto/wire/tlsbatch"
)

// The WebSocket carrier:
// the same stream of frames as the Upgrade carrier, carried in binary
// WebSocket messages (RFC 6455), for paths whose proxies hold back a
// streamed body but pass WebSocket, and for a browser (its only relay
// transport without UDP). A message boundary carries no meaning: the
// frames delimit themselves (wire.go). The WebSocket subprotocol is the
// carrier version (WSProto); the end's token rides in a second
// offered subprotocol, tokenProto+token, as a browser cannot set
// Authorization on a WebSocket (Kubernetes' bearer subprotocol does the
// same); the relay never echoes it.

// WSProto is the WebSocket carrier's version, its subprotocol: CarrierProto
// with '.' for '/', which a subprotocol may not hold (an RFC 7230 token,
// RFC 6455 4.1; a browser refuses it).
const WSProto = "nfltr-share.1"

// WSProtoResume is WSProto with the hop's resume (resume.go): a party offers
// it beside WSProto, and a relay that drains carriers takes it. A relay from
// before it, or one that does not drain, takes WSProto.
const WSProtoResume = "nfltr-share.1.resume"

// tokenProto prefixes the end's token offered as a WebSocket subprotocol.
const tokenProto = "nfltr-token." // #nosec G101 -- the prefix of a subprotocol, not a credential

// CarrierToken is the end's token a carrier request names: its
// Authorization bearer, else (a browser's WebSocket) its token subprotocol.
func CarrierToken(r *http.Request) string {
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return tok
	}
	return subprotocol(r, tokenProto)
}

// subprotocol is what follows prefix in the WebSocket subprotocol r offers
// with it ("": none).
func subprotocol(r *http.Request, prefix string) string {
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if tok, ok := strings.CutPrefix(strings.TrimSpace(p), prefix); ok {
				return tok
			}
		}
	}
	return ""
}

// DialUpgrade opens a carrier as HTTP/1.1 Upgrade to a raw stream,
// Client's default.
func DialUpgrade(ctx context.Context, c *Client, kind Kind, tok string) (rwc io.ReadWriteCloser, broke bool, err error) {
	req, err := carrierRequest(c.atRelay(ctx), c, kind, tok)
	if err != nil {
		return nil, false, err
	}
	resp, err := c.carrierHTTP().Do(req) // #nosec G704 -- the relay the caller chose (Client.Base)
	if err != nil {
		return nil, true, err
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if rwc, ok := resp.Body.(io.ReadWriteCloser); ok && strings.EqualFold(resp.Header.Get("Upgrade"), CarrierProto) {
			asked(ctx, resumeOn(ctx))
			return rwc, false, nil
		}
		_ = resp.Body.Close()
		return nil, false, errNoUpgrade
	}
	defer resp.Body.Close()
	return refused(resp)
}

// DialWebSocket opens a carrier as a WebSocket: a Client's Dial where a
// proxy on the path holds back the Upgrade carrier's stream.
func DialWebSocket(ctx context.Context, c *Client, kind Kind, tok string) (rwc io.ReadWriteCloser, broke bool, err error) {
	op, claim := credential(tok)
	ws, resp, err := wsOpen(ctx, c.url(kind, op), wsDialOptions(c, tok, claim, wsProtos(resumeOn(ctx)))) // #nosec G704 -- the relay the caller chose (Client.Base)
	if err != nil {
		if resp == nil || resp.StatusCode == http.StatusSwitchingProtocols { // a transport error (a browser says no more), or a bad switch
			return nil, resp == nil, err
		}
		return refused(resp)
	}
	p := ws.Subprotocol()
	if p != WSProto && p != WSProtoResume {
		_ = ws.CloseNow()
		return nil, false, errNoUpgrade
	}
	asked(ctx, p == WSProtoResume)
	return wsConn{websocket.NetConn(context.Background(), ws, websocket.MessageBinary), ws}, false, nil
}

// wsProtos is the carrier versions a WebSocket names, the first the best.
func wsProtos(resume bool) []string {
	if resume {
		return []string{WSProtoResume, WSProto}
	}
	return []string{WSProto}
}

// refused maps a carrier answer that did not switch: the relay's refusal,
// a proxy's (broke: tried again), or no switch at all (errNotSwitched).
func refused(resp *http.Response) (io.ReadWriteCloser, bool, error) {
	if resp.Header.Get(RaceHeader) == "lost" { // the relay switched the race's other side
		return nil, true, errLostRace
	}
	if err := statusErr(resp); err != nil {
		return nil, errors.As(err, new(errRetry)), err
	}
	return nil, false, errNotSwitched{resp.StatusCode}
}

// wsConn is a WebSocket's binary messages as a stream; Close drops the
// connection at once (a kill, or after END and the linger): a close
// handshake would wait on a party that may be gone.
type wsConn struct {
	net.Conn
	ws *websocket.Conn
}

// Close drops the connection; its deadlines go first: coder/websocket's
// timers else hold the closed carrier in the heap until they fire,
// Abandon + 5 s after a write (TestWSCloseFreesConn). A passed deadline
// fires them now, and a fired timer leaves the runtime's heap at once;
// a stopped one (a zero deadline) stays there until its P prunes it,
// which a P holding many live timers (a busy relay) leaves until the
// stopped timer's own deadline.
func (c wsConn) Close() error {
	_ = c.Conn.SetDeadline(time.Now())
	return c.ws.CloseNow()
}

// serveWebSocket is ServeCarrier for a WebSocket request: the switch (the
// handshake, 101 with the carrier's subprotocol) once the carrier holds
// the end. Any Origin is accepted, as the mailbox's CORS does: the token
// in the request is the only credential, never a cookie.
func serveWebSocket(w http.ResponseWriter, r *http.Request, e *RelayEnd, first *Frame) {
	resume := e.r.Drain && headerHas(r.Header, "Sec-WebSocket-Protocol", WSProtoResume)
	opt := carrierOpt{first: first, resume: resume} // WebSocket is the ladder's last: no race, no takeover
	if resume {
		opt.keep = keepChargeOf(r.Context(), e.r.quicNow(), e.r.tune)
	}
	serveCarrier(e, func() (net.Conn, io.Reader, bool) {
		conn, err := acceptWebSocket(w, r, wsProtos(resume))
		return conn, conn, err == nil
	}, opt)
}

// hijackHook gives the WebSocket library the connection with the
// carrier's socket settings, as ServeCarrier sets them on its own hijack.
// The library keeps only the bytes its reader holds buffered and then
// reads the connection itself, so the connection it gets reads through
// the hijack's reader: the bytes the server read before the switch (a
// frame sent right after the 101, taken by net/http's background read)
// stay first, also behind a hijacker whose reader wraps another
// (TestWebSocketCarrierKeepsBytesReadBeforeTheSwitch).
type hijackHook struct{ http.ResponseWriter }

func (h hijackHook) Unwrap() http.ResponseWriter { return h.ResponseWriter }

func (h hijackHook) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	if err != nil {
		return conn, brw, err
	}
	_ = conn.SetDeadline(time.Time{}) // the server's timeouts are for requests
	limitUnsent(conn)
	conn = tlsbatch.Batched(conn) // its Close waits for no peer
	rc := readThrough{conn, brw.Reader}
	return rc, bufio.NewReadWriter(bufio.NewReader(rc), brw.Writer), nil
}

// readThrough is a hijacked connection read through the hijack's reader.
type readThrough struct {
	net.Conn
	r io.Reader
}

func (c readThrough) Read(p []byte) (int, error) { return c.r.Read(p) }
