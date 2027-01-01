// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package selfhostedtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// messageSigner holds its key as WebCrypto or Android Keystore does: it
// signs whole messages (SHA-256 inside) and refuses a digest.
type messageSigner struct{ k *ecdsa.PrivateKey }

func (m messageSigner) Public() crypto.PublicKey { return m.k.Public() }

func (messageSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signs messages only")
}

func (m messageSigner) SignMessage(r io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	h := sha256.Sum256(msg)
	return ecdsa.SignASN1(r, m.k, h[:])
}

// TestMessageOnlySignerAgainstTheRelay: a machine key that signs only
// messages (its Sign of a digest errors, as WebCrypto's) enrols at the
// pinned nfltr-relay with the admin code, opens mutual TLS to it as the
// machine, and rotates to another such key; the relay then refuses the old
// certificate.
func TestMessageOnlySignerAgainstTheRelay(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "relay")
	t.Cleanup(serveRelay(t, []string{"--data-dir", dataDir, "--listen", "127.0.0.1", "--http-port", "0"}, nil))
	httpPort := nfltrtestbin.RelayPort(t, dataDir)
	pin := nfltrtestbin.CertPin(t, dataDir)
	base := "https://127.0.0.1:" + strconv.Itoa(httpPort)
	code, err := os.ReadFile(filepath.Join(dataDir, nfltrtestbin.AdminCodeFile)) // #nosec G304 -- the test relay's data dir
	if err != nil {
		t.Fatal(err)
	}
	newSigner := func() messageSigner {
		k, err := machinecert.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		return messageSigner{k}
	}
	c := &machinecert.Client{BaseURL: base, Pin: pin}
	key := newSigner()
	cert, err := c.Enrol(t.Context(), strings.TrimSpace(string(code)), "", "", key)
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	asMachine := func(tc tls.Certificate) int {
		cfg := relaytrust.WithPin(nil, pin)
		cfg.Certificates = []tls.Certificate{tc}
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
		defer hc.CloseIdleConnections()
		resp, err := hc.Get(base + "/api/v1/my/agents")
		if err != nil {
			t.Fatalf("mutual TLS: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if s := asMachine(cert.TLS(key)); s != http.StatusOK {
		t.Fatalf("as the enrolled machine: %d, want 200", s)
	}
	next := newSigner()
	rotated, err := c.Rotate(t.Context(), cert, key, next)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if s := asMachine(rotated.TLS(next)); s != http.StatusOK {
		t.Fatalf("as the rotated machine: %d, want 200", s)
	}
	if s := asMachine(cert.TLS(key)); s != http.StatusUnauthorized && s != http.StatusForbidden {
		t.Fatalf("the rotated-away certificate: %d, want refused", s)
	}
}
