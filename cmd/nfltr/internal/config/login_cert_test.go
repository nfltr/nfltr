// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
)

// certCallback plays a relay with a machine CA: it signs the CSR the CLI put
// in the sign-up URL and answers with the chain, as /cli-signup?csr= does
// (signed: false answers with no chain).
func certCallback(t *testing.T, signed bool) func(string) error {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "machine CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return func(target string) error {
		u, _ := url.Parse(target)
		cb, _ := url.Parse(u.Query().Get("callback"))
		q := cb.Query()
		q.Set("state", u.Query().Get("state"))
		q.Set("machine_id", "m-aaaaaaaaaaaaaaaaaaaaaaaaaa")
		der, err := base64.RawURLEncoding.DecodeString(u.Query().Get("csr"))
		if err != nil || len(der) == 0 {
			t.Errorf("the sign-up URL carries no CSR: %v", err)
			return nil
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil {
			t.Errorf("csr: %v", err)
			return nil
		}
		if signed {
			leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "m-aaaaaaaaaaaaaaaaaaaaaaaaaa"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
			if err != nil {
				t.Error(err)
				return nil
			}
			q.Set("chain", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))+string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})))
			q.Set("name", "box1")
			q.Set("group", "default")
		}
		cb.RawQuery = q.Encode()
		go func() {
			if resp, err := http.Get(cb.String()); err == nil {
				_ = resp.Body.Close()
			}
		}()
		return nil
	}
}

// nfltr login sends a CSR; the chain the relay answers with is saved
// (key 0600, never printed). An answer with no chain fails the login and
// leaves no certificate.
func TestConfigLoginSavesTheMachineCertificate(t *testing.T) {
	for _, signed := range []bool{true, false} {
		configTestSetup(t)
		t.Setenv("NFLTR_SERVER", "relay.test:443")
		machinecli.Forget()
		t.Cleanup(machinecli.Forget)
		orig, origURL := loginOpenBrowser, loginSignupURL
		loginOpenBrowser, loginSignupURL = certCallback(t, signed), "https://relay.test/cli-signup"
		t.Cleanup(func() { loginOpenBrowser, loginSignupURL = orig, origURL })

		stdout, stderr, rc := captureConfigCmd(t, []string{"login", "--timeout", "10s"})
		if (rc == 0) != signed {
			t.Fatalf("signed=%v: rc %d, stderr: %s", signed, rc, stderr)
		}
		if out := stdout + stderr; strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "BEGIN CERTIFICATE") {
			t.Fatalf("a secret was printed:\n%s", out)
		}
		info, err := os.Stat(machinecli.KeyPath())
		if !signed {
			if err == nil {
				t.Fatal("a machine key was saved though the relay issued no certificate")
			}
			continue
		}
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("machine key: %v %v, want 0600", err, info)
		}
		if mc := machinecli.ForRelay("relay.test"); mc == nil || mc.MachineID() != "m-aaaaaaaaaaaaaaaaaaaaaaaaaa" {
			t.Fatalf("no certificate for the relay after login: %v", mc)
		}
	}
}
