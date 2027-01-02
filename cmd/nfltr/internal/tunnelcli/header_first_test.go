// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// TestHTTPHeadersBeforeBodyThroughLocalRelay: a service that sends its
// response headers and its body 2 s later (SSE, a long poll) has its
// headers reach the visitor at once on every way `nfltr http` and `nfltr
// up` serve it: an `nfltr http` share, an E2EE share and an `nfltr up`
// http service. The agent held them until the first body byte.
func TestHTTPHeadersBeforeBodyThroughLocalRelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the local relay subprocess cleanup needs Unix")
	}
	// The body waits until the visitor has the headers (one token on
	// release per request), so the test needs no timing: an agent that
	// holds the headers until the body never delivers them, and the
	// visitor gives up after headersBound (only a hang bound: a 1 s
	// bound failed on a starved machine with the headers on their way).
	const headersBound = 20 * time.Second
	release := make(chan struct{}, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: late\n\n")
	}))
	t.Cleanup(backend.Close)
	relay := startShareTestRelay(t, "DEFAULT_REQUEST_TIMEOUT=30s", "E2EE_TLS_PASSTHROUGH_ENABLED=true", "E2EE_TLS_PASSTHROUGH_BASE_DOMAIN="+orchlocal.LocalShareDomain,
		"E2EE_TLS_PASSTHROUGH_PORT=0") // the relay binds it, no pick-then-bind race
	sniPort := relay.SNIPort
	if sniPort == 0 {
		t.Fatal("the relay reported no bound SNI port (e2ee.tls_passthrough.port)")
	}
	cert, key := selfSignedFiles(t)
	for _, p := range []struct {
		name string
		e2ee bool
		cfg  func(c *Config, shared chan<- string)
	}{
		{"share", false, func(c *Config, shared chan<- string) {
			c.Share, c.OnShareIssued = true, func(r ShareIssueResult) { shared <- r.URL }
		}},
		{"e2ee-share", true, func(c *Config, shared chan<- string) {
			c.Share, c.E2EE, c.E2EECert, c.E2EEKey = true, true, cert, key
			c.OnShareIssued = func(r ShareIssueResult) { shared <- r.URL }
		}},
		{"up-service", false, func(c *Config, shared chan<- string) {
			c.Services = []ServiceSpec{{Name: "web", Kind: agentservices.HTTP, Target: backend.URL, Share: true}}
			c.EnableTCPTunnel = true
			c.OnServiceShare = func(_ string, r ShareIssueResult) { shared <- r.URL }
		}},
	} {
		t.Run(p.name, func(t *testing.T) {
			c := &Config{Server: orchlocal.ServerAddr(relay.Config), HTTPAddr: orchlocal.ProxyURL(relay.Config), TLS: true,
				AgentID: "hdr-first-" + p.name, Retries: 3, RetryWait: 1, HealthAddr: "127.0.0.1:0", Timeout: 60, Routes: backend.URL}
			shared := make(chan string, 1)
			p.cfg(c, shared)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, c) }()
			t.Cleanup(func() { cancel(); <-done })
			var link string
			select {
			case link = <-shared:
			case err := <-done:
				t.Fatalf("agent stopped before its share: %v", err)
			case <-time.After(30 * time.Second):
				t.Fatal("no share URL within 30s")
			}
			u, err := url.Parse(link)
			if err != nil || u.Host == "" {
				t.Fatalf("share URL %q: %v", link, err)
			}
			target, port, scheme := u.Hostname(), relay.ProxyPort, "https"
			tr := &http.Transport{TLSClientConfig: relaytrust.WithPin(nil, relay.Pin)}
			if p.e2ee { // TLS ends on the agent
				port = sniPort
				tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // #nosec G402 -- the test agent's self-signed certificate
			}
			tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
			}
			client := &http.Client{Transport: tr}
			// Keep-alive, then Connection: close (an E2EE session's only
			// request takes another path through the agent).
			for _, last := range []bool{false, true} {
				req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s://%s:%d%s", scheme, target, port, u.Path), nil)
				req.Close = last
				reqCtx, cancelReq := context.WithTimeout(context.Background(), headersBound)
				start := time.Now()
				resp, err := client.Do(req.WithContext(reqCtx))
				if err != nil {
					cancelReq()
					t.Fatalf("connection close %v: no headers within %v (held until the body?): %v", last, headersBound, err)
				}
				t.Logf("connection close %v: headers after %v", last, time.Since(start).Round(time.Millisecond))
				release <- struct{}{}
				body, _ := io.ReadAll(resp.Body)
				cancelReq()
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || string(body) != "data: late\n\n" {
					t.Fatalf("%d %q", resp.StatusCode, body)
				}
			}
		})
	}
}
