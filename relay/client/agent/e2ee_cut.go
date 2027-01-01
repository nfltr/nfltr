// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync/atomic"
)

// A cut E2EE HTTP session never ends its backend's connection cleanly.
//
// The session's TLS ends at the agent, so the backend cannot tell a
// visitor that ended its stream from a carrier (the relay) that ended it
// between two records: crypto/tls reads both as io.EOF. Passed on as a
// half close, the backend of a stream the session switched to (101, a
// CONNECT's 2xx) or of a request body takes a part of an upload for the
// whole. e2eeCut is one session's record of such an end; the backend
// connection a request of that session holds is then reset where it would
// have been closed or half closed (backendConn), on the stream path and
// the HTTP path alike. So is one closed while its request's body is not
// yet whole at the backend (held.short), whoever ended it and why.

// e2eeCut is one E2EE session's failure: its transport ended without the
// visitor's close_notify, or failed (cutWatch).
type e2eeCut struct{ cut atomic.Bool }

// held is one request's hold on its backend connection: its session, and
// whether its body is still short of its end there. That is a state, not
// an event: the transport closes the connection of a request whose
// context ended (the visitor's stream ended) on a goroutine of its own,
// before the body's reader has returned its failure.
type held struct {
	s     *e2eeCut
	short atomic.Bool
}

// failed: the connection h holds must not end cleanly.
func (h *held) failed() bool { return h.s.cut.Load() || h.short.Load() }

// cutWatch is an E2EE session's transport under its TLS. crypto/tls reads
// nothing past the visitor's close_notify, so an end of the transport
// that it does read was not announced: the session is cut. The end is
// handed to crypto/tls on a read of its own, never with the last bytes
// (they may hold the close_notify). A passed deadline is not an end
// (net/http ends its background reads with one, and the session's next
// request then runs on).
type cutWatch struct {
	net.Conn
	s   *e2eeCut
	eof bool // the transport's EOF, held for the next read
}

func (w *cutWatch) Read(p []byte) (int, error) {
	if w.eof {
		w.s.cut.Store(true)
		return 0, io.EOF
	}
	n, err := w.Conn.Read(p)
	switch {
	case err == nil || isTimeout(err):
	case err == io.EOF && n > 0:
		w.eof = true
		return n, nil
	default:
		w.s.cut.Store(true) // an end, or a failure, nobody announced
	}
	return n, err
}

// isTimeout: err is a passed deadline, by any transport's name for it.
func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

// e2eeServerTLS is the TLS server of an E2EE session on raw, its cut
// recorded (cutOf).
func e2eeServerTLS(raw net.Conn, cfg *tls.Config) *tls.Conn {
	return tls.Server(&cutWatch{Conn: raw, s: &e2eeCut{}}, cfg)
}

// cutOf is the record of the E2EE session whose TLS conn is c; a conn
// that is not e2eeServerTLS's (a test's plain one) gets a record of its
// own, never set.
func cutOf(c net.Conn) *e2eeCut {
	if tc, ok := c.(*tls.Conn); ok {
		if w, ok := tc.NetConn().(*cutWatch); ok {
			return w.s
		}
	}
	return &e2eeCut{}
}

// cutBody is a request's body that ends its request's short once it was
// read whole: to its declared length, or to its end.
type cutBody struct {
	io.ReadCloser
	h    *held
	left int64 // of the declared length; negative: none declared
}

func (b *cutBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.left > 0 {
		b.left -= int64(n)
	}
	if err == io.EOF || b.left == 0 {
		b.h.short.Store(false)
	}
	return n, err
}

// errSessionCut is a write to a backend whose session was cut.
var errSessionCut = errors.New("the session was cut: its backend connection is reset")

// backendConn is a connection to an E2EE session's backend, from the
// pooled transport's dial. While a request holds it (hold) and that
// request failed (its session cut, or its body short), its half close and
// close are a reset: an RST on a TCP connection (cutTarget). Once the
// session is cut it takes no more bytes either (an https backend's
// close_notify too).
type backendConn struct {
	net.Conn
	owner atomic.Pointer[held] // the request that holds it
}

func (c *backendConn) isCut() bool {
	h := c.owner.Load()
	return h != nil && h.failed()
}

func (c *backendConn) Write(p []byte) (int, error) {
	if h := c.owner.Load(); h != nil && h.s.cut.Load() {
		return 0, errSessionCut
	}
	return c.Conn.Write(p)
}

func (c *backendConn) CloseWrite() error {
	if c.isCut() {
		cutTarget(c.Conn)
		return errSessionCut
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *backendConn) Close() error {
	if c.isCut() {
		cutTarget(c.Conn)
		return nil
	}
	return c.Conn.Close()
}

// backendDial is dial (nil: the system's) whose connections are
// backendConns.
func backendDial(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if dial == nil {
		dial = new(net.Dialer).DialContext // as a transport with no DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &backendConn{Conn: c}, nil
	}
}

// backendConnOf is the backendConn under a transport's connection (an
// https backend's is TLS on it); nil for any other.
func backendConnOf(c net.Conn) *backendConn {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	bc, _ := c.(*backendConn)
	return bc
}

// taking is ctx for a round trip of the request h through an E2EE
// transport: the backend connection it takes is h's from then on (got
// gets it). Every round trip through such a transport runs in one, so a
// pooled connection is always its present request's. An HTTP/2 connection
// is nobody's: it carries other sessions' requests too, and a request cut
// short there ends as a reset of its own stream.
func (h *held) taking(ctx context.Context, got *atomic.Pointer[backendConn]) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		if tc, ok := i.Conn.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
			return
		}
		if bc := backendConnOf(i.Conn); bc != nil {
			bc.owner.Store(h)
			got.Store(bc)
		}
	}})
}

// hold serves r with next as a request of the session s: the backend
// connection its round trip takes is the request's until next returns (an
// upgraded stream's: until both directions ended), and for good once it
// failed, so what the transport does to it after next returned is a reset
// too.
func (s *e2eeCut) hold(next http.Handler, w http.ResponseWriter, r *http.Request) {
	h := &held{s: s}
	var got atomic.Pointer[backendConn]
	r = r.WithContext(h.taking(r.Context(), &got))
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		h.short.Store(true)
		r.Body = &cutBody{ReadCloser: r.Body, h: h, left: r.ContentLength}
	}
	next.ServeHTTP(w, r)
	if bc := got.Load(); bc != nil && !h.failed() {
		bc.owner.CompareAndSwap(h, nil)
	}
}
