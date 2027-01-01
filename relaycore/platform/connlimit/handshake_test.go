// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connlimit

import (
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
)

// A connection gives its place back however its TLS handshake fails: closed
// at once, junk for a hello, a hello that no version suits, or silence.
func TestFailedHandshakesGiveBackTheirPlace(t *testing.T) {
	//realclock: the kernel's own sockets, and net/http ends the silent handshake
	t.Parallel()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const places = 4
	l := Wrap(inner, Config{Listener: t.Name(), MaxPerIP: places}).(*listener)
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: 500 * time.Millisecond, ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{testcert.Generate(t)}}}
	go func() { _ = srv.ServeTLS(l, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	for _, fail := range []func(net.Conn){
		func(c net.Conn) { _ = c.Close() },
		func(c net.Conn) { _, _ = c.Write([]byte("GET / HTTP/1.0\r\n\r\n")) },
		func(c net.Conn) {
			_ = tls.Client(c, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}).Handshake() // #nosec G402 -- the refused hello
		},
		func(net.Conn) {},
	} {
		for range places {
			c, err := net.Dial("tcp", inner.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			fail(c)
			_ = stalltest.SetReadDeadline(c, 10*time.Second)
			_, _ = io.Copy(io.Discard, c) // until the server ends it
			_ = c.Close()
		}
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		l.mu.Lock()
		n := len(l.open)
		l.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%v still counted after every handshake failed", l.open)
		}
	}
}
