// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package anonshare

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	quic "github.com/nfltr/quic-go"
)

// The layers' CPU (a measurement for docs/spec/double-enc-2026-12-12.md;
// ANON_LAYER_CPU_MB=n runs it): each encryption layer a share's byte
// passes, alone, as process CPU seconds per GB moved (both ends: seal
// and open, write and read). -tags purego measures a CPU without AES/PMULL
// instructions (Go's portable code).

// TestLayerTransportCPU: n MB over loopback by plain TCP, TLS 1.3 (Go's
// choice of suite) and one QUIC stream, writer and reader in this process.
func TestLayerTransportCPU(t *testing.T) {
	t.Parallel()
	mb := layerMB(t)
	cert := selfSigned(t)
	srvTLS := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"x"}, MinVersion: tls.VersionTLS13}
	cliTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}, MinVersion: tls.VersionTLS13}
	for round := 0; round < 2; round++ {
		for _, tr := range []string{"tcp", "tls13", "quic"} {
			w, r := transportPair(t, tr, srvTLS, cliTLS)
			t.Logf("%-5s: %.3f CPU-s/GB", tr, pump(t, w, r, mb))
			w.Close()
			r.Close()
		}
	}
}

func layerMB(t *testing.T) int {
	mb, _ := strconv.Atoi(os.Getenv("ANON_LAYER_CPU_MB"))
	if mb <= 0 {
		t.Skip("a measurement: ANON_LAYER_CPU_MB=<MB> runs it")
	}
	return mb
}

// pump writes mb MB in MaxFrame writes and reads them on the other end;
// the process CPU per GB.
func pump(t *testing.T, w io.WriteCloser, r io.Reader, mb int) float64 {
	total := int64(mb) << 20
	done := make(chan error, 1)
	go func() {
		_, err := io.CopyN(io.Discard, r, total)
		done <- err
	}()
	body := make([]byte, MaxFrame)
	c0 := cpu()
	for sent := int64(0); sent < total; sent += int64(len(body)) {
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return (cpu() - c0).Seconds() / (float64(total) / 1e9)
}

func transportPair(t *testing.T, tr string, srvTLS, cliTLS *tls.Config) (io.WriteCloser, io.ReadCloser) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if tr == "quic" {
		ln, err := quic.ListenAddr("127.0.0.1:0", srvTLS, &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		acc := make(chan quicEnd, 1)
		go func() {
			c, err := ln.Accept(ctx)
			if err != nil {
				acc <- quicEnd{}
				return
			}
			s, _ := c.AcceptStream(ctx)
			acc <- quicEnd{s, c}
		}()
		c, err := quic.DialAddr(ctx, ln.Addr().String(), cliTLS, &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		s, err := c.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Write([]byte{0}); err != nil { // the peer accepts on data
			t.Fatal(err)
		}
		rs := <-acc
		if rs.Stream == nil {
			t.Fatal("no stream")
		}
		if _, err := io.ReadFull(rs, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		return quicEnd{s, c}, rs
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	acc := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			acc <- nil
			return
		}
		if tr == "tls13" {
			tc := tls.Server(c, srvTLS)
			if tc.HandshakeContext(ctx) != nil {
				acc <- nil
				return
			}
			c = tc
		}
		acc <- c
	}()
	var c net.Conn
	if tr == "tls13" {
		c, err = (&tls.Dialer{Config: cliTLS}).DialContext(ctx, "tcp", ln.Addr().String())
	} else {
		c, err = net.Dial("tcp", ln.Addr().String())
	}
	if err != nil {
		t.Fatal(err)
	}
	s := <-acc
	if s == nil {
		t.Fatal("no conn")
	}
	if tc, ok := c.(*tls.Conn); ok {
		t.Logf("tls13 suite: %s", tls.CipherSuiteName(tc.ConnectionState().CipherSuite))
	}
	return c, s
}

// quicEnd is one end's stream; Close ends its connection (closing the
// stream alone left both Conns and the server's Transport running past the
// test: the leak check failed).
type quicEnd struct {
	*quic.Stream
	c *quic.Conn
}

func (e quicEnd) Close() error { return e.c.CloseWithError(0, "") }

func selfSigned(t *testing.T) tls.Certificate {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"x"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}
