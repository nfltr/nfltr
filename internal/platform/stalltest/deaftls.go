// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package stalltest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/tlsbatch"
)

// DeafTLS serves h over TLS as a relay's port does, on one connection in
// memory, sends it req, an upgrade, and reads its 101. The client's end it
// returns takes nothing more until somebody reads it: the relay's next
// write there waits. Call it inside a synctest bubble.
func DeafTLS(t *testing.T, h http.Handler, req string) net.Conn {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cli, srv := net.Pipe()
	ln := &oneConn{c: make(chan net.Conn, 1)}
	ln.c <- srv
	s := &http.Server{Handler: h, ReadHeaderTimeout: time.Minute}
	go func() {
		_ = s.Serve(tlsbatch.NewHTTPListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}))
	}()
	t.Cleanup(func() { _ = cli.Close(); _ = s.Close() })
	c := tls.Client(cli, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}) // #nosec G402 -- a test's own certificate, in memory
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the upgrade was answered %v, %v; want 101", resp, err)
	}
	return c
}

// oneConn is a listener of the connections put in c.
type oneConn struct {
	c    chan net.Conn
	once sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	c, ok := <-l.c
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *oneConn) Close() error   { l.once.Do(func() { close(l.c) }); return nil }
func (l *oneConn) Addr() net.Addr { return &net.UnixAddr{Name: "memory"} }
