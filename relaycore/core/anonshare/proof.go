// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// A relay proves its identity key (the signed relay list's pin,
// relaylist.Relay.Pin) on every connection before a client with a Pin
// sends anything on it: the client's first exchange on each new TLS
// connection, and on each QUIC carrier session, is GET <kind>/v1/proof,
// answered 204 with relaylist.ProofHeader, the relay's signature over the
// connection's TLS exporter (relaylist.Prove; RFC 5705, RFC 8446 7.5, as
// RFC 9266's tls-exporter). A man in the middle with a valid certificate
// has another exporter, so it can neither make the proof nor pass the
// relay's on (spec/RelayList.tla Dial). One round trip more per
// connection, and no request, token or pass reaches a relay that does not
// prove its key.

// proofOp is the proof request's op (Client.url).
const proofOp = "proof"

// proofTimeout bounds the proof exchange on a fresh connection.
var proofTimeout = 10 * time.Second

// tlsStateKey holds a QUIC carrier connection's TLS state in its
// requests' context (net/http sets Request.TLS for *tls.Conn only).
type tlsStateKey struct{}

// withTLS is ctx holding cs for Prove (a QUIC carrier connection's).
func withTLS(ctx context.Context, cs *tls.ConnectionState) context.Context {
	return context.WithValue(ctx, tlsStateKey{}, cs)
}

// connTLS is the TLS state r came over: the HTTPS stream's, else a QUIC
// carrier connection's (nil: none).
func connTLS(r *http.Request) *tls.ConnectionState {
	if r.TLS != nil {
		return r.TLS
	}
	cs, _ := r.Context().Value(tlsStateKey{}).(*tls.ConnectionState)
	return cs
}

// Prove is h answering the proof request with id's proof for the
// connection it came on (a relay's share routes and its QUIC carriers;
// nil id: h as it is, a relay on no list).
func Prove(id ed25519.PrivateKey, h http.Handler) http.Handler {
	if id == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/v1/"+proofOp) {
			h.ServeHTTP(w, r)
			return
		}
		p, err := relaylist.Prove(id, connTLS(r), relaylist.RoleRelay)
		if err != nil {
			http.Error(w, "this relay proves its key over TLS only", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set(relaylist.ProofHeader, p)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
}

// host is the relay's host[:port] (c.Base's), for ErrPin.
func (c *Client) host() string {
	if u, err := url.Parse(c.Base); err == nil && u.Host != "" {
		return u.Host
	}
	return c.Base
}

// prove asks the relay for its proof on the fresh connection rw (TLS
// state cs, read through rd) and checks it against c.Pin; any failure is
// relaylist.ErrPin, and the connection is not to be used.
func (c *Client) prove(ctx context.Context, rw net.Conn, rd *bufio.Reader, cs *tls.ConnectionState) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(KindShare, proofOp), nil)
	if err != nil {
		return err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = rw.SetDeadline(d)
		defer func() { _ = rw.SetDeadline(time.Time{}) }()
	}
	if err := req.Write(rw); err != nil {
		return err
	}
	resp, err := http.ReadResponse(rd, req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return relaylist.ErrPin{Relay: c.host()}
	}
	return relaylist.CheckProof(c.Pin, c.host(), cs, relaylist.RoleRelay, resp.Header.Get(relaylist.ProofHeader))
}

// provedConn is a TLS connection the relay proved its key on: reads go
// through the reader the proof's answer was read with.
type provedConn struct {
	net.Conn
	rd *bufio.Reader
}

func (p *provedConn) Read(b []byte) (int, error) { return p.rd.Read(b) }

// ConnectionState is the TLS state below (net/http's Response.TLS).
func (p *provedConn) ConnectionState() tls.ConnectionState {
	if s, ok := p.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		return s.ConnectionState()
	}
	return tls.ConnectionState{}
}

// CloseWrite is the connection's half close, when it has one.
func (p *provedConn) CloseWrite() error {
	if w, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.New("anonshare: no half close")
}

// provedDial is dial (a Transport's DialTLSContext) with the relay's
// proof checked on each connection before it is used.
func (c *Client) provedDial(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		s, ok := conn.(interface{ ConnectionState() tls.ConnectionState })
		if !ok {
			_ = conn.Close()
			return nil, relaylist.ErrPin{Relay: c.host()}
		}
		cs := s.ConnectionState()
		pctx, cancel := context.WithTimeout(ctx, proofTimeout)
		defer cancel()
		rd := bufio.NewReader(conn)
		if err := c.prove(pctx, conn, rd, &cs); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return &provedConn{conn, rd}, nil
	}
}

// refusedRT refuses every request: a Pin with a transport whose
// connections cannot be proved (a caller's own RoundTripper).
type refusedRT struct{ c *Client }

func (r refusedRT) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, relaylist.ErrPin{Relay: r.c.host()}
}
