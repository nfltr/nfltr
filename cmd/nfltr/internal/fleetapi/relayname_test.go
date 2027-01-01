// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/org/relayname"
)

// A signature names the relay by what its connection proved: its public
// name, or its certificate where it is pinned or where another relay may
// have the same name. What the relay answers is in none of it.
func TestRelayNameIsWhatTLSProved(t *testing.T) {
	t.Parallel()
	const other = "victim-relay.example.com"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://"+other+"/")
		w.Header().Set("X-Nfltr-Relay-Names", other)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	cert := srv.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	own := relayname.OfCertificate(cert.Raw)
	pin := relaytrust.Fingerprint(cert.Raw)
	// example.com, which the test certificate names, dialled on loopback
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", addr)
		}}
	t.Cleanup(tr.CloseIdleConnections)
	for _, c := range []struct{ what, base, pin, want string }{
		{"a public name", "https://Example.com.:8444", "", "example.com"},
		{"a loopback address", srv.URL, "", own},
		{"a pinned certificate, by its public name", "https://example.com:8444", pin, own},
		{"a pin of an earlier certificate, the name verified", "https://example.com:8444", strings.Repeat("0", 64), "example.com"},
	} {
		cl := Client{base: c.base, pin: c.pin, http: &http.Client{Transport: tr}}
		if got, err := cl.RelayName(); err != nil || got != c.want {
			t.Errorf("%s: %q, %v, want %q", c.what, got, err, c.want)
		}
	}
	plain := Client{base: "http://example.com", http: &http.Client{Transport: tr}}
	if got, err := plain.RelayName(); err == nil || !strings.Contains(err.Error(), "nfltr login --relay") {
		t.Errorf("without TLS: %q, %v", got, err)
	}
	// A certificate nobody vouches for names nothing.
	strange := tr.Clone()
	t.Cleanup(strange.CloseIdleConnections)
	strange.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if got, err := (Client{base: srv.URL, http: &http.Client{Transport: strange}}).RelayName(); err == nil {
		t.Errorf("an unverified relay is named %q", got)
	}
}
