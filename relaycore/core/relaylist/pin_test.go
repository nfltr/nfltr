// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaylist

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestProof (spec/RelayList.tla Dial, mutant unpinned): a relay's proof
// of its identity key on a TLS connection verifies against its pin; a
// relay with another key, a proof carried over from another connection
// (a man in the middle passing the relay's proof on), a proof of the
// other role, or none, is refused with ErrPin.
func TestProof(t *testing.T) {
	t.Parallel()
	pub, id, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	var mu sync.Mutex
	var proofs []string
	key := id
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		p, err := Prove(key, r.TLS, RoleRelay)
		if err != nil {
			t.Error(err)
		}
		proofs = append(proofs, p)
		w.Header().Set(ProofHeader, p)
	}))
	srv.EnableHTTP2 = false
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	get := func() *http.Response {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	pin := PinOf(pub)
	a := get()
	if err := CheckProof(pin, "r", a.TLS, RoleRelay, a.Header.Get(ProofHeader)); err != nil {
		t.Fatalf("the relay's own proof: %v", err)
	}
	b := get() // another connection
	var pe ErrPin
	for name, err := range map[string]error{
		"another connection's proof": CheckProof(pin, "r", b.TLS, RoleRelay, a.Header.Get(ProofHeader)),
		"the other role":             CheckProof(pin, "r", a.TLS, RoleChain, a.Header.Get(ProofHeader)),
		"no proof":                   CheckProof(pin, "r", a.TLS, RoleRelay, ""),
		"no TLS":                     CheckProof(pin, "r", nil, RoleRelay, a.Header.Get(ProofHeader)),
		"a bad pin":                  CheckProof("BwcH", "r", a.TLS, RoleRelay, a.Header.Get(ProofHeader)),
	} {
		if !errors.As(err, &pe) {
			t.Errorf("%s: %v, want ErrPin", name, err)
		}
	}
	mu.Lock()
	key = other
	mu.Unlock()
	c := get()
	err := CheckProof(pin, "r", c.TLS, RoleRelay, c.Header.Get(ProofHeader))
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "nothing was sent to it") {
		t.Fatalf("a relay with another key: %v, want ErrPin naming the next step", err)
	}
	if _, err := Prove(id, nil, RoleRelay); err == nil {
		t.Fatal("a proof without TLS")
	}
}
