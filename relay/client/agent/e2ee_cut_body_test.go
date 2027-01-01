// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

// The body of a longer upload, as far as the relay let it through.
const cutBodySent = "BEGIN; DELETE FROM orders; -- "

// cutBodyDeclared is the request's Content-Length: the visitor had this
// much to send.
const cutBodyDeclared = 1000

// TestRelayCannotEndARequestBodyCleanlyAtTheBackend: an E2EE HTTP session
// (a share's TLS ending at the agent) BEFORE any protocol switch. The
// visitor sent a POST's head and the first bytes of its body; the relay
// ended the visitor's direction between two TLS records, with no
// close_notify. A backend that held the TLS itself would read a TLS
// error there. Behind the agent, which knows the body is short, its
// connection is reset on both paths: ended as a client that left would
// end it, a backend that reads its body to the end of the stream, or
// takes a short read of the declared length for the body (a handler's
// rfile.read(n), a CGI's stdin), acts on the truncated upload.
func TestRelayCannotEndARequestBodyCleanlyAtTheBackend(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"stream", "http"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			// The relay's cut: the visitor's direction ends under its TLS,
			// between two records, with no close_notify.
			got, err := shortBodyEnd(t, path, func(_ *tls.Conn, visitor net.Conn) error { return visitor.(*net.TCPConn).CloseWrite() })
			if err == nil {
				t.Fatalf("the relay ended the visitor's direction after %d of the %d bytes of a request body, with no close_notify from the visitor, yet the backend read %q and then a clean end of its stream (a FIN: its read returned nil): the agent knew the body was short and ended the backend's connection as a client that left would",
					len(cutBodySent), cutBodyDeclared, got)
			}
		})
	}
}

// TestVisitorsShortBodyResetsTheBackend: a visitor that ends its own
// stream (close_notify) inside a request body leaves the backend a part
// of it just the same: its connection is reset on both paths.
func TestVisitorsShortBodyResetsTheBackend(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"stream", "http"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			got, err := shortBodyEnd(t, path, func(cl *tls.Conn, _ net.Conn) error { return cl.CloseWrite() })
			if err == nil {
				t.Fatalf("the visitor ended its stream after %d of the %d bytes of a request body, yet the backend read %q and then a clean end of its stream", len(cutBodySent), cutBodyDeclared, got)
			}
		})
	}
}

// shortBodyEnd runs one E2EE HTTP session on path (stream or http) whose
// visitor sends a POST's head and cutBodySent of its cutBodyDeclared
// bytes, then ends its direction with end; it returns what the backend
// read of the body and how its stream ended.
func shortBodyEnd(t *testing.T, path string, end func(cl *tls.Conn, visitor net.Conn) error) ([]byte, error) {
	t.Helper()
	cert, _, err := generateSelfSignedCert("cutbody")
	if err != nil {
		t.Fatal(err)
	}
	cfg := newE2EETLSConfig(cert, "cutbody")
	var wrap func(http.Handler) http.Handler // nil: the stream path
	if path == "http" {
		wrap = func(h http.Handler) http.Handler { return h }
	}
	type ended struct {
		got []byte
		err error
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	backend := make(chan ended, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			backend <- ended{nil, err}
			return
		}
		defer c.Close() //nolint:errcheck
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		br := bufio.NewReader(c)
		// the head only: the body is read from the stream itself, as a
		// handler's rfile.read(n) does
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				backend <- ended{nil, err}
				return
			}
			if line == "\r\n" {
				break
			}
		}
		got, err := io.ReadAll(io.LimitReader(br, cutBodyDeclared)) // nil: the stream ended cleanly (a FIN)
		backend <- ended{got, err}
	}()

	visitor, agentEnd := tcpPair(t)
	t.Cleanup(func() { _ = visitor.Close(); _ = agentEnd.Close() })
	_ = visitor.SetDeadline(time.Now().Add(30 * time.Second))
	u, _ := url.Parse("http://" + ln.Addr().String())
	go serveE2EEConn(e2eeServerTLS(agentEnd, cfg.tlsConfig), u, false, netip.Addr{}, wrap, slog.New(slog.DiscardHandler), e2eeHeaderTimeout, nil)

	cl := tls.Client(visitor, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // test-only self-signed cert
	if _, err := io.WriteString(cl, "POST /load HTTP/1.1\r\nHost: x\r\nContent-Type: application/sql\r\nContent-Length: 1000\r\n\r\n"+cutBodySent); err != nil {
		t.Fatal(err)
	}
	if err := end(cl, visitor); err != nil {
		t.Fatal(err)
	}
	e := <-backend
	return e.got, e.err
}
