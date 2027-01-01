// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/machinecert"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// A presence connection made with a machine certificate near its end is
// closed at the certificate's end (machinecred.TransportFor closes one 5
// min before the end, one opened inside those 5 min at the end): a watching command's next call opens one presenting the
// renewed certificate, never the old one on a kept connection. Without it
// the connection stays open (the transport keeps idle connections).
func TestPresenceConnectionClosesByTheCertificatesEnd(t *testing.T) {
	machinetest.Enrolled(t, "127.0.0.1")
	dir := filepath.Dir(machinecli.CertPath())
	caCert, caKey := writeCA(t)
	machinetest.Age(t, dir, caCert, caKey, -3*time.Second) // valid 2-3 s more
	machinecli.Forget()
	s, _, err := machinecert.LoadPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := s.Leaf.NotAfter

	clock := stalltest.Start(t)
	closed := make(chan time.Time, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed {
			select {
			case closed <- time.Now():
			default:
			}
		}
	}
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, pin := strings.TrimPrefix(srv.URL, "https://"), relaytrust.Fingerprint(srv.Certificate().Raw)

	if _, code, err := Presence(host, true, pin, nil)(context.Background(), "/"); err != nil || code != http.StatusOK {
		t.Fatalf("presence call: %d, %v; want 200 with the machine certificate", code, err)
	}
	select {
	case at := <-closed:
		if at.After(notAfter.Add(time.Second + clock.Stalled())) { // timer and scheduling slack
			t.Fatalf("connection closed at %v, past the certificate's end %v", at, notAfter)
		}
	case <-stalltest.After(max(time.Until(notAfter), 0) + 5*time.Second):
		t.Fatalf("connection still open past the certificate's end %v", notAfter)
	}
}

// Past the 90-day grace the relay refuses the renewal for good and the
// expired certificate is presented; machinecred's dialer closes that
// connection at once (past its end), so the relay's 401 never arrives.
// The lookup is still the machine's refusal (exit 2 auth), not
// "unreachable" (TestCertsSeamless "past the 90-day
// grace" got exit 5, "use of closed network connection").
func TestPresenceOfARefusedExpiredCertificateIsAnAuthError(t *testing.T) {
	machinetest.Enrolled(t, "127.0.0.1")
	dir := filepath.Dir(machinecli.CertPath())
	caCert, caKey := writeCA(t)
	machinetest.Age(t, dir, caCert, caKey, 91*24*time.Hour)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // the renewal and every call: refused
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, pin := strings.TrimPrefix(srv.URL, "https://"), relaytrust.Fingerprint(srv.Certificate().Raw)
	t.Setenv(relaytrust.PinEnv, pin)
	s, key, err := machinecert.LoadPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.BaseURL = srv.URL // the renewal goes to this relay
	if err := machinecert.SavePair(dir, s, key); err != nil {
		t.Fatal(err)
	}
	machinecli.Forget()

	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = NewNames(host, true, pin, nil, false).Target(ctx, Dest{Name: svcname.Name{Where: "home9", Service: "echo"}})
	if nfnet.CodeOf(err) != nfnet.CodeAuth || !errors.Is(err, nfnet.ErrMachineRefused) {
		t.Fatalf("resolving with a refused, expired certificate: %v (code %v), want the machine's refusal (auth)", err, nfnet.CodeOf(err))
	}
}

// writeCA writes a throwaway machine CA (PEM certificate, PKCS#8 key) for
// machinetest.Age.
func writeCA(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	certFile, keyFile = filepath.Join(d, "ca.pem"), filepath.Join(d, "ca.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
