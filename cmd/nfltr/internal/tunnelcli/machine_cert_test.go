// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// An enrolled machine's agent presents its certificate to its relay's TLS
// and sends no key; with mTLS files, to a plaintext relay or another
// relay it presents none. Enrolment is the credential.
func TestAgentPresentsMachineCertificate(t *testing.T) {
	var seen []*x509.Certificate
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.TLS.PeerCertificates }))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	machinetest.Enrolled(t, "127.0.0.1")

	for _, cfg := range []*Config{
		{Server: host, TLS: false},
		{Server: host, TLS: true, TLSCert: "agent.crt"},
		{Server: "relay.other:443", TLS: true},
	} {
		if machineCredential(cfg) != nil {
			t.Fatalf("%+v presents the machine certificate", cfg)
		}
	}
	cfg := &Config{Server: host, TLS: true}
	mc := machineCredential(cfg)
	if mc == nil {
		t.Fatal("an enrolled machine presents no certificate")
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: mc.RelayTLS(true), ForceAttemptHTTP2: true}}
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if len(seen) == 0 || len(seen[0].URIs) != 1 || seen[0].URIs[0].String() != "spiffe://nfltr.xyz/m/m-aaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("the relay saw %v", seen)
	}

	if _, err := ParseHTTPArgs([]string{"8080", "--server", host}, io.Discard); err != nil {
		t.Fatalf("an enrolled machine: %v", err)
	}
	if _, err := ParseHTTPArgs([]string{"8080", "--server", "relay.other:443"}, io.Discard); err == nil || !strings.Contains(err.Error(), "nfltr login") {
		t.Fatalf("no certificate for this relay: %v", err)
	}
}

// --insecure-skip-verify is about the local service: a relay whose certificate
// does not verify still gets no request.
func TestSkipVerifyIsNotForTheRelay(t *testing.T) {
	//serial: machinetest.Enrolled sets the environment
	refused, asked := make(chan string, 64), make(chan string, 64)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { asked <- r.URL.Path }))
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = log.New(lineWriter(func(l string) {
		if strings.Contains(l, "TLS handshake error") {
			refused <- l
		}
	}), "", 0)
	srv.StartTLS()
	defer srv.Close()
	machinetest.Enrolled(t, "127.0.0.1")
	run, err := newTunnelRun(&Config{Server: strings.TrimPrefix(srv.URL, "https://"), AgentID: "a", TLS: true, SkipVerify: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer run.close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run.runAgent(ctx) }()
	select {
	case <-refused:
	case p := <-asked:
		t.Errorf("a relay with an unknown certificate was asked %s", p)
	}
	cancel()
	<-done
}

type lineWriter func(string)

func (w lineWriter) Write(p []byte) (int, error) { w(string(p)); return len(p), nil }

// An enrolled machine's share request (POST /api/v1/share, nfltr up and
// nfltr http) presents the machine certificate and sends no key: the
// relay authenticates it as the machine, as the agent connection (the own-relay smoke's share link failed 401 without it).
func TestShareRequestPresentsMachineCertificate(t *testing.T) {
	var seen []*x509.Certificate
	var key string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, key = r.TLS.PeerCertificates, r.Header.Get("X-API-Key")
		_, _ = io.WriteString(w, `{"url":"https://s.relay.test/"}`)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(srv.Certificate().Raw))
	machinetest.Enrolled(t, "127.0.0.1")

	got := RequestShareURL(t.Context(), &Config{Server: strings.TrimPrefix(srv.URL, "https://"), TLS: true, HTTPAddr: srv.URL})
	if got.Err != nil || got.URL != "https://s.relay.test/" {
		t.Fatalf("share: %+v", got)
	}
	if len(seen) == 0 || len(seen[0].URIs) != 1 || seen[0].URIs[0].String() != "spiffe://nfltr.xyz/m/"+machinetest.MachineID {
		t.Fatalf("the relay saw %v", seen)
	}
	if key != "" {
		t.Fatalf("a key was sent beside the certificate: %q", key)
	}
}
