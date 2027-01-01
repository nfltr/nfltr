// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package connectquic serves the clients' data connection over QUIC
// (dataplane.ConnectALPN) on a relay's quiclink Node, whichever Node that
// is (the agent link's, the share carriers'): a connection of that ALPN is
// a client's, named so that it can never be an agent's or a carrier's
// peer, and the session it opens with header dataplane.ConnectProto is an
// HTTP/1.1 connection of the relay's /connect handler, the one its TCP
// port serves, which hijacks it at the 101 as it does a TCP one. The Node
// stays its owner's: it asks Peer for each accepted connection and offers
// Session each session.
package connectquic

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
)

// peerPrefix starts every client connection's name: an agent's is its
// bind token (hex), a carrier's its address, so neither starts with it and
// the relay, which opens sessions by those names, opens none toward a
// client.
const peerPrefix = "connect/"

// openWait is how long a connection may live without a data connection's
// session: it holds no credential yet, so it holds nothing longer.
const openWait = 10 * time.Second

// Server hands clients' sessions to an HTTP handler. Its methods are safe
// on a nil Server, which takes nothing.
type Server struct {
	srv   *http.Server
	ln    *listener
	n     atomic.Uint64
	conns sync.Map // a peer's name -> its *peerConn while it lives
	tlsOf sync.Map // a session not yet accepted -> its connection's TLS state
}

type peerConn struct {
	q    *quic.Conn
	idle *time.Timer // closes q unless a session came (openWait)
}

type tlsKey struct{}

// New serves h (the relay's /connect handler) until Close. A request's
// RemoteAddr is the client's UDP address and its TLS the QUIC
// connection's, so a client certificate is its credential as on TCP.
func New(h http.Handler) *Server {
	s := &Server{ln: &listener{ch: make(chan net.Conn), done: make(chan struct{})}}
	s.srv = &http.Server{ReadHeaderTimeout: openWait, IdleTimeout: openWait,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.TLS, _ = r.Context().Value(tlsKey{}).(*tls.ConnectionState)
			h.ServeHTTP(w, r)
		}),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if cs, ok := s.tlsOf.LoadAndDelete(c); ok {
				ctx = context.WithValue(ctx, tlsKey{}, cs)
			}
			return ctx
		}}
	go func() { _ = s.srv.Serve(s.ln) }()
	return s
}

// Peer names q when it is a client's connection (ALPN
// dataplane.ConnectALPN): the Node's ServedPeer returns the name.
func (s *Server) Peer(q *quic.Conn) (string, bool) {
	if s == nil || q.ConnectionState().TLS.NegotiatedProtocol != dataplane.ConnectALPN {
		return "", false
	}
	// The counter: a client's next connection from the same address is
	// another peer, never the one that is ending.
	peer := peerPrefix + q.RemoteAddr().String() + "/" + strconv.FormatUint(s.n.Add(1), 10)
	idle := time.AfterFunc(openWait, func() { _ = q.CloseWithError(quiclink.CodeDone, "no data connection") })
	s.conns.Store(peer, &peerConn{q: q, idle: idle})
	go func() {
		<-q.Context().Done()
		idle.Stop()
		s.conns.Delete(peer)
	}()
	return peer, true
}

// Session takes sess, a session peer opened with header on the Node, and
// reports whether it did: every session of a client's connection, served
// when its header is dataplane.ConnectProto and reset otherwise, and a
// session with that header from any other peer, reset. The rest are the
// Node's owner's.
func (s *Server) Session(peer string, header []byte, sess peerlink.Session) bool {
	client, proto := strings.HasPrefix(peer, peerPrefix), string(header) == dataplane.ConnectProto
	if s == nil || !client && !proto {
		return false
	}
	c, ok := s.conns.Load(peer)
	nc, isConn := sess.(net.Conn)
	if !client || !proto || !ok || !isConn {
		_ = sess.Reset()
		return true
	}
	c.(*peerConn).idle.Stop()
	cs := c.(*peerConn).q.ConnectionState().TLS
	s.tlsOf.Store(nc, &cs)
	select {
	case s.ln.ch <- nc:
	case <-s.ln.done:
		s.tlsOf.Delete(nc)
		_ = sess.Reset()
	}
	return true
}

// Close ends the server with its Node: no session is taken any more. A
// data connection already hijacked ends as its /connect handler ends it
// (the relay's drain), or with its QUIC connection.
func (s *Server) Close() {
	if s == nil {
		return
	}
	s.ln.close()
	_ = s.srv.Close()
}

// listener is a net.Listener of the clients' sessions.
type listener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) close() { l.once.Do(func() { close(l.done) }) }

func (l *listener) Close() error   { l.close(); return nil }
func (l *listener) Addr() net.Addr { return &net.UDPAddr{} }
