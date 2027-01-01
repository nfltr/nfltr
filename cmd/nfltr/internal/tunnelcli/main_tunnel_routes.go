// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/relayoutage"
	"github.com/nfltr/nfltr/relay/client/termtext"
)

// ---------------------------------------------------------------------------

// routeMap maps a path prefix (e.g., "fossil") to a backend URL.
// The empty-string key "" is the default/fallback route.
type routeMap map[string]*url.URL

// parseRoutes parses the ROUTES configuration and builds a routeMap.
//
// Format: comma-separated entries, each either:
//   - A bare URL (contains "://") → becomes the default/fallback route (key "").
//   - "name=url" → creates a named prefix route.
//
// Example: "http://localhost:8080,app=http://localhost:3000"
// Results in a default route to :8080 and /app/... routed to :3000.
func parseRoutes(routesEnv string) routeMap {
	m := make(routeMap)

	if routesEnv == "" {
		return m
	}

	for entry := range strings.SplitSeq(routesEnv, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		// Detect bare URL vs name=url:
		// A bare URL has no "=" before "://" (or no "=" at all).
		eqIdx := strings.IndexByte(entry, '=')
		isBareURL := eqIdx < 0 || strings.Contains(entry[:eqIdx], "://")

		if isBareURL {
			if !strings.Contains(entry, "://") {
				log.Printf("WARNING: ignoring invalid route entry %q (expected name=url or bare URL with scheme)", entry)
				continue
			}
			parsed, err := url.Parse(entry)
			if err != nil {
				log.Printf("WARNING: ignoring invalid default URL %q: %v", entry, err)
				continue
			}
			m[""] = parsed
			continue
		}

		name := strings.TrimLeft(strings.TrimSpace(entry[:eqIdx]), "/")
		rawURL := strings.TrimSpace(entry[eqIdx+1:])
		parsed, err := url.Parse(rawURL)
		if err != nil {
			log.Printf("WARNING: ignoring route %q: %v", entry, err)
			continue
		}
		m[name] = parsed
		log.Printf("Route: /%s/ → %s", name, rawURL)
	}
	return m
}

// pathAllowed reports whether reqURL (as the relay sends it, no leading
// "/") is under one of allow's path prefixes ("/github" admits /github and
// /github/..., not /githubx); an empty allow admits every path. A path
// that a backend may read as another one is refused, so that it cannot
// resolve outside the prefix: dot segments, empty segments, a backslash, a
// ";" (servlet containers drop it and what follows in a segment), an
// encoded slash or dot, and an encoded "%" (a second encoding).
func pathAllowed(allow []string, reqURL string) bool {
	if len(allow) == 0 {
		return true
	}
	raw, _, _ := strings.Cut(reqURL, "?")
	p, err := url.PathUnescape("/" + raw)
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	if err != nil || clean != p || strings.ContainsAny(p, `\;`) {
		return false
	}
	for _, enc := range []string{"%2f", "%2e", "%25"} {
		if strings.Contains(strings.ToLower(raw), enc) {
			return false
		}
	}
	p = strings.TrimSuffix(p, "/")
	for _, a := range allow {
		if a = strings.TrimSuffix(a, "/"); p == a || strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}

// DefaultHealthAddr is http's and share's health server: loopback, a port of
// its own (the log line "health:" names it), so agents on one machine do not
// collide and no other interface is opened (TestHealthServerIsLoopbackOnAPortOfItsOwn).
const DefaultHealthAddr = "127.0.0.1:0"

// startHealthServer serves /healthz on addr and returns the address it
// bound ("" when it could not bind; the agent runs on without it).
func startHealthServer(addr string, healthy *atomic.Bool) (*http.Server, string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if healthy.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready"))
		}
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("health server error: %v", err)
		return srv, ""
	}
	go func() { _ = srv.Serve(l) }()
	return srv, l.Addr().String()
}

func envOrDefaultInt(key string, def int) int { return cliutil.EnvOrDefaultInt(key, def) }

func envOrDuration(key string, fallback time.Duration) time.Duration {
	return cliutil.EnvOrDuration(key, fallback)
}

// parseLabels converts a "key=value,key=value" string into a map.
// Empty input returns nil. Invalid entries (missing =) are silently skipped.
func ParseLabels(s string) map[string]string {
	return cliutil.ParseLabels(s)
}

func ParseGRPCServer(addr string) (string, int) {
	return cliutil.ParseGRPCServer(addr)
}

type shareIssuePolicy struct {
	BasicAuth       string            `json:"basic_auth,omitempty"`
	AllowedIPs      []string          `json:"allowed_ips,omitempty"`
	BearerToken     string            `json:"bearer_token,omitempty"`
	RequiredHeaders map[string]string `json:"required_headers,omitempty"`
	Preset          string            `json:"preset,omitempty"`
	ExpiresAt       string            `json:"expires_at,omitempty"`
	Login           bool              `json:"login,omitempty"`
	LoginAllow      []string          `json:"login_allow,omitempty"`
}

type ShareIssueResult struct {
	URL           string            `json:"url"`
	Code          string            `json:"code,omitempty"`
	AgentID       string            `json:"agent_id,omitempty"`
	Expires       string            `json:"expires,omitempty"`
	Protected     bool              `json:"protected,omitempty"`
	Preset        string            `json:"preset,omitempty"`
	Service       string            `json:"service,omitempty"`
	AccessLabel   string            `json:"access_label,omitempty"`
	AccessSummary string            `json:"access_summary,omitempty"`
	Policy        *shareIssuePolicy `json:"policy,omitempty"`

	Err error // why no share was issued; nil when URL is set
	// unregistered: the relay refused it since it holds no registration of
	// the agent (askShare).
	unregistered bool
	refused      bool // the relay refused it for a reason of its own (4xx): its answer stands
}

// requireIssuedSharePolicy hands the credentials of share, as the relay
// returned them, to the agent's E2EE sessions, the only hop that reads E2EE
// requests (an IP allowlist is the relay's to check). It reports whether
// the agent now enforces them. Without that, the relay refuses the share's
// E2EE connections: it never passes them through unchecked.
func requireIssuedSharePolicy(e2ee *agent.E2EESetup, share ShareIssueResult) (bool, error) {
	p := share.Policy
	if p == nil || (p.BasicAuth == "" && p.BearerToken == "" && len(p.RequiredHeaders) == 0) {
		return false, nil
	}
	err := e2ee.RequireSharePolicy(share.Code, agent.SharePolicy{
		BasicAuth:       p.BasicAuth,
		BearerToken:     p.BearerToken,
		RequiredHeaders: p.RequiredHeaders,
	})
	return err == nil, err
}

// shareHTTPRequestTimeout bounds a share request, throttled resends
// included (relayoutage.ShareClient).
const shareHTTPRequestTimeout = 15 * time.Second

func printShareIssueDetails(w io.Writer, issue ShareIssueResult) {
	if issue.URL == "" {
		return
	}
	_, _ = fmt.Fprintf(w, "%s              %s\n", cliutil.Dim("Share URL"), cliutil.Cyan(issue.URL))
	if issue.AccessLabel != "" {
		_, _ = fmt.Fprintf(w, "  Access               %s\n", issue.AccessLabel)
	}
	if issue.AccessSummary != "" {
		_, _ = fmt.Fprintf(w, "  Policy               %s\n", issue.AccessSummary)
	}
	if issue.Expires != "" {
		_, _ = fmt.Fprintf(w, "  Expires              %s\n", issue.Expires)
	}
	if issue.Policy == nil {
		return
	}
	if issue.Policy.BasicAuth != "" {
		_, _ = fmt.Fprintf(w, "  Basic Auth           curl -u \"%s\" <url>\n", issue.Policy.BasicAuth)
	}
	if issue.Policy.BearerToken != "" {
		_, _ = fmt.Fprintf(w, "  Bearer token         curl -H \"Authorization: Bearer %s\" <url>\n", issue.Policy.BearerToken)
	}
	for name, value := range issue.Policy.RequiredHeaders {
		_, _ = fmt.Fprintf(w, "  Required header      %s=%s\n", name, value)
	}
	if issue.Policy.Login {
		who := "the owner"
		if len(issue.Policy.LoginAllow) > 0 {
			who += ", " + strings.Join(issue.Policy.LoginAllow, ", ")
		}
		_, _ = fmt.Fprintf(w, "  Sign-in              %s\n", who)
	}
	if len(issue.Policy.AllowedIPs) > 0 {
		_, _ = fmt.Fprintf(w, "  IP allowlist         %s\n", strings.Join(issue.Policy.AllowedIPs, ","))
	}
}

// requestShareURL calls POST /api/v1/share on the rpc-server's HTTP endpoint
// and returns the public share URL printed for the operator.
// On any error it logs a warning and returns a result with no URL and the
// error. ctx ends the request.
func RequestShareURL(ctx context.Context, cfg *Config) ShareIssueResult {
	fail := func(format string, a ...any) ShareIssueResult {
		err := fmt.Errorf(format, a...)
		log.Printf("WARNING: share URL: %v", err)
		return ShareIssueResult{Err: err}
	}
	endpoint := DefaultHTTPBase(cfg) + "/api/v1/share"

	// Build optional JSON body with per-share access policy.
	type policyBody struct {
		BasicAuth       string            `json:"basic_auth,omitempty"`
		AllowedIPs      []string          `json:"allowed_ips,omitempty"`
		BearerToken     string            `json:"bearer_token,omitempty"`
		RequiredHeaders map[string]string `json:"required_headers,omitempty"`
		Preset          string            `json:"preset,omitempty"`
		TTL             string            `json:"ttl,omitempty"`
		Service         string            `json:"service,omitempty"`
		Login           bool              `json:"login,omitempty"`
		LoginAllow      []string          `json:"login_allow,omitempty"`
		// E2EE: the share's TLS ends here, so the relay names its URL on
		// the SNI passthrough; else on its own share host.
		E2EE bool `json:"e2ee,omitempty"`
	}
	body := policyBody{Service: cfg.shareService, Login: cfg.ShareLogin, E2EE: shareTLSOnAgent(cfg)}
	for e := range strings.SplitSeq(cfg.ShareLoginAllow, ",") {
		if e = strings.TrimSpace(e); e != "" {
			body.LoginAllow = append(body.LoginAllow, e)
		}
	}
	if cfg.ShareAuth != "" {
		body.BasicAuth = cfg.ShareAuth
	}
	if cfg.ShareIPAllowlist != "" {
		for entry := range strings.SplitSeq(cfg.ShareIPAllowlist, ",") {
			if e := strings.TrimSpace(entry); e != "" {
				body.AllowedIPs = append(body.AllowedIPs, e)
			}
		}
	}
	if cfg.ShareBearer != "" {
		body.BearerToken = cfg.ShareBearer
	}
	if len(cfg.ShareHeaders) > 0 {
		body.RequiredHeaders = make(map[string]string)
		for _, h := range cfg.ShareHeaders {
			if name, val, ok := strings.Cut(h, "="); ok && name != "" {
				body.RequiredHeaders[strings.TrimSpace(name)] = val
			}
		}
	}
	if cfg.SharePreset != "" {
		body.Preset = cfg.SharePreset
	}
	if cfg.ShareTTL != "" {
		body.TTL = cfg.ShareTTL
	}

	var reqBody []byte
	if body.BasicAuth != "" || len(body.AllowedIPs) > 0 || body.BearerToken != "" || len(body.RequiredHeaders) > 0 || body.Preset != "" || body.TTL != "" || body.Service != "" || body.Login || body.E2EE {
		b, err := json.Marshal(body)
		if err != nil {
			return fail("cannot marshal policy: %v", err)
		}
		reqBody = b
	}

	client := relayoutage.ShareClient()
	if mc := machineCredential(cfg); mc != nil {
		client = certShareClient(mc) // the certificate is the credential
	}
	// A machine that sleeps while it waits for the answer finds the wait's
	// time over when it wakes, though the relay answered: it asks once more.
	// The relay gives an agent's active code again.
	var resp *http.Response
	var err error
	for again := false; ; again = true {
		requestCtx, cancel := context.WithTimeout(ctx, shareHTTPRequestTimeout)
		defer cancel()
		req, rerr := http.NewRequestWithContext(requestCtx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
		if rerr != nil {
			return fail("cannot build request: %v", rerr)
		}
		if cfg.AgentID != "" {
			req.Header.Set("X-Agent-Id", cfg.AgentID)
		}
		if reqBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err = client.Do(req)
		if ne, ok := errors.AsType[net.Error](err); again || !ok || !ne.Timeout() {
			break
		}
	}
	if err != nil {
		return fail("request failed (%s): %v", endpoint, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		r := fail("%s returned %d: %s", endpoint, resp.StatusCode, termtext.Long(strings.TrimSpace(string(msg))))
		r.unregistered = saysUnregistered(resp.StatusCode, string(msg))
		r.refused = !r.unregistered && resp.StatusCode < http.StatusInternalServerError
		return r
	}

	var payload ShareIssueResult
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return fail("cannot decode response: %v", err)
	}
	if body.Login && (payload.Policy == nil || !payload.Policy.Login) {
		// A relay without share sign-in ignores login and issues an open
		// link: never show it.
		return fail("this relay does not support share sign-in (--share-login); the link it issued without sign-in is not shown: update the relay or share without --share-login")
	}
	return payload
}

// DefaultHTTPBase is the relay's HTTP base URL: --http-addr, else the one
// for --server (cliutil.RelayHTTPBaseURL: NFLTR_PROXY_URL, else derived
// from the gRPC host).
func DefaultHTTPBase(cfg *Config) string {
	if cfg.HTTPAddr != "" { // --http-addr: share, browse and API links alike
		return strings.TrimRight(cfg.HTTPAddr, "/")
	}
	return cliutil.RelayHTTPBaseURL(cfg.Server, cfg.TLS, os.Getenv)
}

// buildMTLSConfig creates a *tls.Config for mutual TLS.
// The agent presents its client certificate and validates the server against
// the CA bundle. When caFile is empty, the system certificate pool is used.
func BuildMTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	return cliutil.BuildMTLSConfig(certFile, keyFile, caFile)
}
