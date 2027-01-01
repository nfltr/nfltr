// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The embedded server offers only algorithms ssh-audit passes (or only
// warns about for OpenSSH < 9.9 interop: curve25519, group16), found by the
// last ssh-audit run.
// x/crypto's defaults also offered SHA-1 (diffie-hellman-group14-sha1,
// hmac-sha1, hmac-sha1-96, ssh-rsa host signatures and user auth), NIST
// ECDH, 2048-bit DH and encrypt-and-MAC hmac-sha2.
func TestServerRefusesWeakAlgorithms(t *testing.T) {
	addr := startNoAuth(t)
	refused := []ssh.Config{
		{KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1}},
		{KeyExchanges: []string{ssh.KeyExchangeDH14SHA256}},
		{KeyExchanges: []string{ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521}},
		{Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA1}},
		{Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.InsecureHMACSHA196}},
		{Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA256, ssh.HMACSHA512}},
	}
	for _, c := range refused {
		if err := dialWith(addr, c, nil); err == nil {
			t.Errorf("handshake with %+v succeeded; want refused", c)
		}
	}
	accepted := []ssh.Config{
		{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		{KeyExchanges: []string{ssh.KeyExchangeCurve25519}},
		{KeyExchanges: []string{"curve25519-sha256@libssh.org"}},
		{KeyExchanges: []string{ssh.KeyExchangeDH16SHA512}},
		{Ciphers: []string{ssh.CipherChaCha20Poly1305}},
		{Ciphers: []string{ssh.CipherAES128GCM}},
		{Ciphers: []string{ssh.CipherAES256GCM}},
		{Ciphers: []string{ssh.CipherAES256CTR}, MACs: []string{ssh.HMACSHA256ETM}},
		{Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA512ETM}},
	}
	for _, c := range accepted {
		if err := dialWith(addr, c, nil); err != nil {
			t.Errorf("handshake with %+v: %v; want accepted", c, err)
		}
	}
}

// testSigner is a HostSigner of a fresh Ed25519 key (the server's only
// host key source).
func testSigner(t testing.TB) func() (ssh.Signer, error) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return func() (ssh.Signer, error) { return s, nil }
}

func startNoAuth(t *testing.T) string {
	t.Helper()
	srv, err := New(Config{NoAuth: true, HostSigner: testSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return serveOn(t, srv)
}

// serveOn serves srv on a loopback port until the test ends.
func serveOn(tb testing.TB, srv *Server) string {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeConn(c)
		}
	}()
	return ln.Addr().String()
}

func dialWith(addr string, c ssh.Config, hostKeyAlgs []string) error {
	cfg := &ssh.ClientConfig{
		Config:            c,
		User:              "t",
		HostKeyCallback:   ssh.InsecureIgnoreHostKey(), //nolint:gosec // test only
		HostKeyAlgorithms: hostKeyAlgs,
		Timeout:           50 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return err
	}
	return client.Close()
}
