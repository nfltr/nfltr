// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust/relaytrusttest"
)

// A dial that fails after its TCP connection closes that connection: the
// far end reads its end while the caller still waits to try again (a
// client that retries for days would else run out of sockets).
func TestAFailedDialClosesItsConnection(t *testing.T) {
	t.Parallel()
	cert := relaytrusttest.New(t).Kinds[0].Cert
	for name, tc := range map[string]struct {
		proxy bool
		serve func(net.Conn)
	}{
		"the certificate is not trusted": {serve: func(c net.Conn) {
			_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake() //nolint:gosec // test server
		}},
		"the relay speaks no TLS": {serve: func(c net.Conn) { _, _ = io.WriteString(c, "SSH-2.0-other\r\n") }},
		"the proxy refuses": {proxy: true, serve: func(c net.Conn) {
			if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			ended := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					ended <- err
					return
				}
				defer c.Close() //nolint:errcheck
				_ = stalltest.SetDeadline(c, 5*time.Second)
				tc.serve(c)
				_, err = io.Copy(io.Discard, c)
				ended <- err
			}()
			var proxy *url.URL
			if tc.proxy {
				proxy = &url.URL{Scheme: "http", Host: ln.Addr().String()}
			}
			ctx, cancel := stalltest.WithTimeout(context.Background(), 50*time.Second)
			defer cancel() // after the far end's read: the context's end would close the connection
			if conn, err := dialConn(ctx, proxy, true, &tls.Config{RootCAs: x509.NewCertPool()}, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port); err == nil {
				_ = conn.Close()
				t.Fatal("the dial succeeded")
			}
			var timeout net.Error
			if err := <-ended; errors.As(err, &timeout) && timeout.Timeout() {
				t.Fatal("the failed dial left its connection open")
			}
		})
	}
}
