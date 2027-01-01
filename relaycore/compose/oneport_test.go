// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/platform/readahead"
)

// TestSplitAgentsRoutesByALPN: on the one public port a TLS connection
// offering the agent ALPN, a share code's E2EE name, the agent link's
// magic and the HTTP/2 preface on plaintext go to the agent side; a
// browser's h2 or http/1.1 and plaintext HTTP/1 go to web. Each side
// reads the connection from its first byte (a full TLS handshake there),
// the web side's socket read ahead.
func TestSplitAgentsRoutesByALPN(t *testing.T) {
	t.Parallel()
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	agents, web := SplitAgents(public, func(sni string) bool { return sni == "e2ee.example.test" }, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { _ = agents.Close(); _ = web.Close() })
	srvTLS := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"h2", "http/1.1"}}
	addr := public.Addr().String()

	for _, tc := range []struct {
		name  string
		agent bool
		alpn  []string // TLS when non-nil
		sni   string
		plain string
	}{
		{name: "agent ALPN", agent: true, alpn: dataplane.AgentNextProtos()},
		{name: "browser h2", alpn: []string{"h2", "http/1.1"}},
		{name: "http/1.1", alpn: []string{"http/1.1"}},
		{name: "E2EE share name", agent: true, alpn: []string{"h2"}, sni: "e2ee.example.test"},
		{name: "any other name", alpn: []string{"h2"}, sni: "www.example.test"},
		{name: "plaintext agent link", agent: true, plain: dataplane.AgentLinkMagic + "rest"},
		{name: "plaintext h2c", agent: true, plain: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"},
		{name: "plaintext HTTP/1", plain: "GET / HTTP/1.1\r\n\r\n"},
	} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		want, other := web, agents
		if tc.agent {
			want, other = agents, web
		}
		done := make(chan error, 1)
		if tc.plain != "" {
			go func() { _, err := io.WriteString(c, tc.plain); done <- err }()
		} else {
			go func() {
				// #nosec G402 -- the test's own self-signed certificate
				tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: tc.alpn, ServerName: tc.sni}) //nolint:gosec
				done <- tc.Handshake()
			}()
		}
		got := accept(t, want)
		if got == nil {
			t.Fatalf("%s: nothing on the %s side", tc.name, map[bool]string{true: "agent", false: "web"}[tc.agent])
		}
		if _, ahead := got.(*session.PrefixConn).Conn.(*readahead.Conn); ahead == tc.agent {
			t.Errorf("%s: socket read ahead %v, want %v (the web side's TLS reads whole segments)", tc.name, ahead, !tc.agent)
		}
		if tc.plain != "" {
			b := make([]byte, len(tc.plain))
			if _, err := io.ReadFull(got, b); err != nil || string(b) != tc.plain {
				t.Errorf("%s: read %q %v, want the client's bytes from the first", tc.name, b, err)
			}
		} else if err := tls.Server(got, srvTLS).Handshake(); err != nil {
			t.Errorf("%s: TLS behind the split: %v", tc.name, err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: client: %v", tc.name, err)
		}
		_ = got.Close()
		_ = c.Close()
		if o := acceptNow(other); o != nil {
			_ = o.Close()
			t.Errorf("%s: a connection on the other side too", tc.name)
		}
	}
}

// accept takes one connection from l within 10 s (nil: none).
func accept(t *testing.T, l net.Listener) net.Conn {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			close(ch)
			return
		}
		ch <- c
	}()
	select {
	case c := <-ch:
		return c
	case <-stalltest.After(10 * time.Second): //realclock: real loopback sockets
		return nil
	}
}

// acceptNow is a connection already waiting on l's side, if any.
func acceptNow(l net.Listener) net.Conn {
	s := l.(*splitSide)
	select {
	case c := <-s.conns:
		return c
	default:
		return nil
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestSplitAgentsDrainAnswersTakenConnections: closing the web side (the
// HTTP server's drain) stops the port, yet a connection the port took
// before, whose first bytes come only after, still comes out of web; then
// web's Accept ends, and the agent side serves on until its own Close.
func TestSplitAgentsDrainAnswersTakenConnections(t *testing.T) {
	t.Parallel()
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	took := make(chan struct{}, 1)
	agents, web := SplitAgents(signalAccept{public, took}, nil, slog.New(slog.DiscardHandler))
	c, err := net.Dial("tcp", public.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	<-took          // the port took c; it has sent nothing yet
	_ = web.Close()
	// The socket itself is closed (a dial could reach another test's
	// listener on the freed port).
	stopped := make(chan error, 1)
	go func() { _, err := public.Accept(); stopped <- err }()
	select {
	case err := <-stopped:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("the port after the drain began: %v, want net.ErrClosed", err)
		}
	case <-stalltest.After(5 * time.Second): //realclock: real loopback sockets
		t.Fatal("the port accepts after the drain began")
	}
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// Its server takes it only later: the port waits for it (a drop at once
	// would lose it).
	time.Sleep(100 * time.Millisecond) //realclock: real loopback sockets
	got := accept(t, web)
	if got == nil {
		t.Fatal("a connection the port took before the drain did not come out of web")
	}
	_ = got.Close()
	if _, err := web.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("web's Accept after the drain: %v, want net.ErrClosed", err)
	}
	ended := make(chan error, 1)
	go func() { _, err := agents.Accept(); ended <- err }()
	select {
	case err := <-ended:
		t.Fatalf("the agent side's Accept ended before its Close: %v", err)
	case <-time.After(100 * time.Millisecond): //realclock: real loopback sockets
	}
	_ = agents.Close()
	if err := <-ended; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the agent side's Accept after its Close: %v, want net.ErrClosed", err)
	}
}

// signalAccept says on took each connection its listener accepted.
type signalAccept struct {
	net.Listener
	took chan struct{}
}

func (l signalAccept) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.took <- struct{}{}
	}
	return c, err
}
