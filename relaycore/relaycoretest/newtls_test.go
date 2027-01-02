// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
)

// TestNewTLSServesVerifiedTLS: NewTLS's relay carries a session to a
// client that verifies it against its certificate alone (host name
// checked), agent link and data connections both, and refuses a
// plaintext client.
func TestNewTLSServesVerifiedTLS(t *testing.T) {
	t.Parallel()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	r := relaycoretest.NewTLS(t, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k})
	cfg := nfnet.Config{Relay: r.Proxy, AgentRelay: r.GRPC, Agent: "chat", Token: r.Key, RelayTLS: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	d, err := nfnet.NewDialer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	s := &sdk{r: r, cfg: cfg, d: d}
	c, ac := s.pair(t, s.listen(t, nfnet.ListenOptions{}))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWrite()
	if b, err := io.ReadAll(ac); err != nil || string(b) != "ping" {
		t.Fatalf("accepted read %q, %v", b, err)
	}
	_ = c.Close()
	_ = ac.Close()

	plain, err := nfnet.NewDialer(nfnet.Config{Relay: r.Proxy, AgentRelay: r.GRPC, Token: r.Key, Plaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	ps := &sdk{r: r, cfg: s.cfg, d: plain}
	if _, err := ps.dial(t, 5*time.Second); err == nil {
		t.Fatal("a plaintext client reached the TLS relay")
	}
}
