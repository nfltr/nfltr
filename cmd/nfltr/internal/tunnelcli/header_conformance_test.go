// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orchlocal"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// Header round-trip conformance of the HTTP tunnel: through a real local
// relay, a visitor's request reaches a service the way a standard reverse
// proxy (net/http/httputil.ReverseProxy with SetXForwarded, Caddy) forwards
// it, and the service's response reaches the visitor. One row per header
// behaviour, run on every way `nfltr http` and `nfltr up` serve a service.

// echoed is what the conformance backend received.
type echoed struct {
	Method  string              `json:"method"`
	Host    string              `json:"host"`
	Header  map[string][]string `json:"header"`
	BodyLen int                 `json:"body_len"`
	BodySHA string              `json:"body_sha"`
}

// conformanceBackend echoes requests (/echo), checks a request's origin as
// a CSRF-protecting app does (/csrf: Origin and Referer must name the host
// the request was for, from X-Forwarded-Host/Proto as a framework behind a
// trusted proxy reads them), redirects (/redirect/*) and sets cookies and
// repeated headers (/cookies, /dup).
func conformanceBackend(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		e := echoed{Method: r.Method, Host: r.Host, Header: r.Header, BodyLen: len(body), BodySHA: hex.EncodeToString(sum[:])}
		public := r.Header.Get("X-Forwarded-Proto") + "://" + r.Header.Get("X-Forwarded-Host")
		switch r.URL.Path {
		case "/csrf":
			if r.Header.Get("Origin") != public || !strings.HasPrefix(r.Header.Get("Referer"), public+"/") {
				http.Error(w, "csrf: cross-origin request", http.StatusForbidden)
				return
			}
		case "/redirect/backend":
			http.Redirect(w, r, "http://"+r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()+"/next", http.StatusFound)
			return
		case "/redirect/public":
			http.Redirect(w, r, public+"/next", http.StatusFound)
			return
		case "/redirect/relative":
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		case "/cookies":
			w.Header().Add("Set-Cookie", "a=1; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "b=2; Domain=app.example; Path=/x; Secure")
		case "/dup":
			w.Header().Add("X-Dup", "1")
			w.Header().Add("X-Dup", "2")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(e)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// conformanceCase is one header behaviour: the request a visitor sends to
// path and what must hold for the response and what the backend saw.
type conformanceCase struct {
	name   string
	method string
	path   string
	header [][2]string
	body   func() (io.Reader, int64) // nil: none; length -1 is chunked
	check  func(t *testing.T, p conformancePath, resp *http.Response, e *echoed)
}

// conformancePath is one way a visitor's request reaches the service.
type conformancePath struct {
	name    string
	public  string // the share URL's scheme://host
	backend string // the backend's host:port
	rewrite bool   // --host-header rewrite
	// e2ee: the agent ends the visitor's TLS (X-Forwarded-For is the address
	// the relay accepted the visitor's connection from, sent in the session
	// open) and passes Location as the service sent it, as
	// httputil.ReverseProxy does; the relay-visible path makes a Location
	// naming the service relative, as nginx's proxy_redirect does.
	e2ee bool
}

func headerValues(e *echoed, k string) []string { return e.Header[http.CanonicalHeaderKey(k)] }

func wantValues(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

func randomBody(n int) func() (io.Reader, int64) {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return func() (io.Reader, int64) { return bytes.NewReader(b), int64(n) }
}

func chunkedBody(n int) func() (io.Reader, int64) {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return func() (io.Reader, int64) { return io.MultiReader(bytes.NewReader(b)), -1 }
}

func sameBody(body func() (io.Reader, int64)) func(*testing.T, conformancePath, *http.Response, *echoed) {
	return func(t *testing.T, _ conformancePath, _ *http.Response, e *echoed) {
		r, _ := body()
		b, _ := io.ReadAll(r)
		sum := sha256.Sum256(b)
		if e.BodyLen != len(b) || e.BodySHA != hex.EncodeToString(sum[:]) {
			t.Errorf("backend got %d bytes (sha %s), sent %d", e.BodyLen, e.BodySHA, len(b))
		}
	}
}

var conformanceCases = func() []conformanceCase {
	chunked, large := chunkedBody(3<<20+17), randomBody(16<<20)
	location := func(want func(p conformancePath) string) func(*testing.T, conformancePath, *http.Response, *echoed) {
		return func(t *testing.T, p conformancePath, resp *http.Response, _ *echoed) {
			if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != want(p) {
				t.Errorf("%d Location %q, want 302 %q", resp.StatusCode, resp.Header.Get("Location"), want(p))
			}
		}
	}
	return []conformanceCase{
		{name: "host", method: "GET", path: "/echo", check: func(t *testing.T, p conformancePath, _ *http.Response, e *echoed) {
			want := strings.TrimPrefix(strings.TrimPrefix(p.public, "http://"), "https://")
			if p.rewrite {
				want = p.backend
			}
			if e.Host != want {
				t.Errorf("Host = %q, want %q", e.Host, want)
			}
		}},
		{name: "forwarded headers are the relay's", method: "GET", path: "/echo",
			header: [][2]string{{"X-Forwarded-Host", "evil.example"}, {"X-Forwarded-For", "198.51.100.1"}, {"X-Forwarded-Proto", "https"},
				{"Forwarded", "for=198.51.100.1;host=evil.example"}, {"X-Real-Ip", "198.51.100.1"}},
			check: func(t *testing.T, p conformancePath, _ *http.Response, e *echoed) {
				u, _ := url.Parse(p.public)
				wantValues(t, "X-Forwarded-Host", headerValues(e, "X-Forwarded-Host"), u.Host)
				wantValues(t, "X-Forwarded-Proto", headerValues(e, "X-Forwarded-Proto"), u.Scheme)
				// The visitor's address as the relay accepted its connection,
				// never the address the visitor claimed, in X-Forwarded-For
				// and X-Real-IP alike.
				wantValues(t, "X-Forwarded-For", headerValues(e, "X-Forwarded-For"), "127.0.0.1")
				wantValues(t, "X-Real-Ip", headerValues(e, "X-Real-Ip"), "127.0.0.1")
				wantValues(t, "Forwarded", headerValues(e, "Forwarded"))
			}},
		{name: "origin and referer unchanged", method: "POST", path: "/csrf",
			header: [][2]string{{"Origin", "<public>"}, {"Referer", "<public>/form?step=2#frag"}},
			check: func(t *testing.T, p conformancePath, resp *http.Response, e *echoed) {
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("same-origin POST refused by the app's CSRF check: %d", resp.StatusCode)
				}
				wantValues(t, "Origin", headerValues(e, "Origin"), p.public)
				wantValues(t, "Referer", headerValues(e, "Referer"), p.public+"/form?step=2#frag")
			}},
		{name: "cross-origin refused by the app", method: "POST", path: "/csrf",
			header: [][2]string{{"Origin", "https://evil.example"}, {"Referer", "https://evil.example/x"}},
			check: func(t *testing.T, _ conformancePath, resp *http.Response, _ *echoed) {
				if resp.StatusCode != http.StatusForbidden {
					t.Errorf("cross-origin POST: %d, want the app's 403", resp.StatusCode)
				}
			}},
		{name: "cookie", method: "GET", path: "/echo", header: [][2]string{{"Cookie", "a=1; b=2"}},
			check: func(t *testing.T, _ conformancePath, _ *http.Response, e *echoed) {
				wantValues(t, "Cookie", headerValues(e, "Cookie"), "a=1; b=2")
			}},
		{name: "set-cookie", method: "GET", path: "/cookies", check: func(t *testing.T, _ conformancePath, resp *http.Response, _ *echoed) {
			wantValues(t, "Set-Cookie", resp.Header.Values("Set-Cookie"), "a=1; Path=/; HttpOnly", "b=2; Domain=app.example; Path=/x; Secure")
		}},
		{name: "location relative", method: "GET", path: "/redirect/relative", check: location(func(conformancePath) string { return "/next" })},
		{name: "location public", method: "GET", path: "/redirect/public", check: location(func(p conformancePath) string { return p.public + "/next" })},
		{name: "location backend", method: "GET", path: "/redirect/backend", check: location(func(p conformancePath) string {
			if p.e2ee {
				return "http://" + p.backend + "/next"
			}
			return "/next"
		})},
		{name: "authorization", method: "GET", path: "/echo", header: [][2]string{{"Authorization", "Basic YXBwOnNlY3JldA=="}},
			check: func(t *testing.T, _ conformancePath, _ *http.Response, e *echoed) {
				wantValues(t, "Authorization", headerValues(e, "Authorization"), "Basic YXBwOnNlY3JldA==")
			}},
		{name: "app's bearer token reaches the service", method: "GET", path: "/echo", header: [][2]string{{"Authorization", "Bearer app-token"}},
			check: func(t *testing.T, _ conformancePath, _ *http.Response, e *echoed) {
				wantValues(t, "Authorization", headerValues(e, "Authorization"), "Bearer app-token")
			}},
		{name: "app's ApiKey token reaches the service", method: "GET", path: "/echo", header: [][2]string{{"Authorization", "ApiKey app-key"}},
			check: func(t *testing.T, _ conformancePath, _ *http.Response, e *echoed) {
				wantValues(t, "Authorization", headerValues(e, "Authorization"), "ApiKey app-key")
			}},
		{name: "hop-by-hop stripped", method: "GET", path: "/echo",
			header: [][2]string{{"Connection", "X-Hop"}, {"X-Hop", "1"}, {"Keep-Alive", "timeout=5"}, {"Proxy-Authorization", "Basic eDp5"}, {"X-End", "kept"}},
			check: func(t *testing.T, _ conformancePath, _ *http.Response, e *echoed) {
				for _, h := range []string{"X-Hop", "Keep-Alive", "Proxy-Authorization"} {
					wantValues(t, h, headerValues(e, h))
				}
				wantValues(t, "X-End", headerValues(e, "X-End"), "kept")
			}},
		{name: "duplicate request headers", method: "GET", path: "/echo", header: [][2]string{{"X-Dup", "a"}, {"X-Dup", "b"}},
			check: func(t *testing.T, _ conformancePath, _ *http.Response, e *echoed) {
				wantValues(t, "X-Dup", headerValues(e, "X-Dup"), "a", "b")
			}},
		{name: "duplicate response headers", method: "GET", path: "/dup", check: func(t *testing.T, _ conformancePath, resp *http.Response, _ *echoed) {
			wantValues(t, "X-Dup", resp.Header.Values("X-Dup"), "1", "2")
		}},
		{name: "chunked body", method: "POST", path: "/echo", body: chunked, check: sameBody(chunked)},
		{name: "large body", method: "POST", path: "/echo", body: large, check: sameBody(large)},
	}
}()

// credentialCases run on a path whose every request carries the relay's
// own credential (a share's --share-auth): the edge that
// checked it (the relay, or the agent of an E2EE share) removes it, and the
// request is otherwise forwarded as on any path.
var credentialCases = []conformanceCase{
	{name: "the relay's credential never reaches the service", method: "GET", path: "/echo",
		header: [][2]string{{"X-Forwarded-For", "198.51.100.1"}, {"X-Real-Ip", "198.51.100.1"}},
		check: func(t *testing.T, _ conformancePath, resp *http.Response, e *echoed) {
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, want the credential accepted", resp.StatusCode)
			}
			wantValues(t, "Authorization", headerValues(e, "Authorization"))
			wantValues(t, "X-Forwarded-For", headerValues(e, "X-Forwarded-For"), "127.0.0.1")
			wantValues(t, "X-Real-Ip", headerValues(e, "X-Real-Ip"), "127.0.0.1")
		}},
}

// TestHTTPHeaderConformanceThroughLocalRelay runs conformanceCases through
// a real local relay on each path: an `nfltr http` share (the relay reads
// the request: same-pod in-process serving, the agent's HTTP tunnel), the
// same with --host-header rewrite, an E2EE share (verified: the relay routes
// the visitor's TLS by SNI and the agent ends it), with and without rewrite,
// and an `nfltr up` http service under an agent: identity.
func TestHTTPHeaderConformanceThroughLocalRelay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the local relay subprocess cleanup needs Unix")
	}
	relay := startShareTestRelay(t, "E2EE_TLS_PASSTHROUGH_ENABLED=true", "E2EE_TLS_PASSTHROUGH_BASE_DOMAIN="+orchlocal.LocalShareDomain,
		"E2EE_TLS_PASSTHROUGH_PORT=0") // the relay binds it, no pick-then-bind race
	sniPort := relay.SNIPort
	if sniPort == 0 {
		t.Fatal("the relay reported no bound SNI port (e2ee.tls_passthrough.port)")
	}
	backend := conformanceBackend(t)
	cert, key := selfSignedFiles(t)
	backendHost := strings.TrimPrefix(backend.URL, "http://")
	base := func(id string) *Config {
		return &Config{
			Server: orchlocal.ServerAddr(relay.Config), HTTPAddr: orchlocal.ProxyURL(relay.Config), TLS: true,
			AgentID: id, Retries: 3, RetryWait: 1, HealthAddr: "127.0.0.1:0", Timeout: 60, Routes: backend.URL,
		}
	}
	shareAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("visitor:pw"))
	for _, p := range []struct {
		name          string
		rewrite, e2ee bool
		cfg           func(shared chan<- string) *Config
		// credential: the relay's credential every request carries (a
		// share's --share-auth), run with credentialCases.
		credential string
	}{
		{"share", false, false, func(shared chan<- string) *Config {
			c := base("hdr-share")
			c.Share, c.OnShareIssued = true, func(r ShareIssueResult) { shared <- r.URL }
			return c
		}, ""},
		{"share/host-header-rewrite", true, false, func(shared chan<- string) *Config {
			c := base("hdr-rewrite")
			c.Share, c.RewriteHost, c.OnShareIssued = true, true, func(r ShareIssueResult) { shared <- r.URL }
			return c
		}, ""},
		{"e2ee-share", false, true, func(shared chan<- string) *Config {
			c := base("hdr-e2ee")
			c.Share, c.E2EE, c.E2EECert, c.E2EEKey = true, true, cert, key
			c.OnShareIssued = func(r ShareIssueResult) { shared <- r.URL }
			return c
		}, ""},
		{"e2ee-share/host-header-rewrite", true, true, func(shared chan<- string) *Config {
			c := base("hdr-e2ee-rw")
			c.Share, c.E2EE, c.E2EECert, c.E2EEKey, c.RewriteHost = true, true, cert, key, true
			c.OnShareIssued = func(r ShareIssueResult) { shared <- r.URL }
			return c
		}, ""},
		{name: "share/share-auth", cfg: func(shared chan<- string) *Config {
			c := base("hdr-share-auth")
			c.Share, c.ShareAuth, c.OnShareIssued = true, "visitor:pw", func(r ShareIssueResult) { shared <- r.URL }
			return c
		}, credential: shareAuth},
		{name: "e2ee-share/share-auth", e2ee: true, cfg: func(shared chan<- string) *Config {
			c := base("hdr-e2ee-auth")
			c.Share, c.ShareAuth, c.E2EE, c.E2EECert, c.E2EEKey = true, "visitor:pw", true, cert, key
			c.OnShareIssued = func(r ShareIssueResult) { shared <- r.URL }
			return c
		}, credential: shareAuth},
		{"up-service", false, false, func(shared chan<- string) *Config {
			c := base("hdr-up")
			c.Services = []ServiceSpec{{Name: "web", Kind: agentservices.HTTP, Target: backend.URL, Share: true}}
			c.EnableTCPTunnel = true
			c.OnServiceShare = func(_ string, r ShareIssueResult) { shared <- r.URL }
			return c
		}, ""},
	} {
		t.Run(p.name, func(t *testing.T) {
			shared := make(chan string, 1)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, p.cfg(shared)) }()
			t.Cleanup(func() {
				cancel()
				select {
				case <-done:
				case <-stalltest.After(10 * time.Second):
					t.Error("agent did not stop")
				}
			})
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
			// The relay-visible path: the share's host on the relay's HTTP port.
			path := conformancePath{name: p.name, public: fmt.Sprintf("https://%s:%d", u.Hostname(), relay.ProxyPort),
				backend: backendHost, rewrite: p.rewrite, e2ee: p.e2ee}
			prefix := strings.TrimSuffix(u.Path, "/")
			tr := &http.Transport{TLSClientConfig: relaytrust.WithPin(nil, relay.Pin), DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", relay.ProxyPort))
			}}
			if p.e2ee { // the share's host on the relay's SNI port: TLS ends on the agent
				path.public = fmt.Sprintf("https://%s:%d", u.Hostname(), sniPort)
				tr = &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // #nosec G402 -- the test agent's self-signed certificate
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", sniPort))
					},
				}
			}
			client := &http.Client{
				Transport:     tr,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				Timeout:       60 * time.Second,
			}
			cases := conformanceCases
			if p.credential != "" {
				cases = credentialCases
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					var body io.Reader
					length := int64(0)
					if c.body != nil {
						body, length = c.body()
					}
					req, _ := http.NewRequest(c.method, path.public+prefix+c.path, body)
					req.ContentLength = length
					if p.credential != "" {
						req.Header.Set("Authorization", p.credential)
					}
					for _, h := range c.header {
						req.Header.Add(h[0], strings.ReplaceAll(h[1], "<public>", path.public))
					}
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close() //nolint:errcheck
					raw, _ := io.ReadAll(resp.Body)
					var e echoed
					if resp.StatusCode == http.StatusOK {
						if err := json.Unmarshal(raw, &e); err != nil {
							t.Fatalf("%d %q: %v", resp.StatusCode, raw, err)
						}
					}
					c.check(t, path, resp, &e)
					if t.Failed() { // e.g. a relay's 504: no echo, so every header reads as missing
						t.Logf("response %d %v: %s", resp.StatusCode, resp.Header, raw)
					}
				})
			}
		})
	}
}

// selfSignedFiles writes a certificate for *.localhost and its key, the
// E2EE agent's (--e2ee-cert, --e2ee-key).
func selfSignedFiles(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost", "*.localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
