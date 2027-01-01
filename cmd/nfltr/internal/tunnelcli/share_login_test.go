// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// TestShareLoginFlags: --share-login is a share the relay checks, so it
// needs a share whose TLS the relay ends: a share without an agent certificate is one
// (the default, and --mode verified, which has no certificate for the
// share's name); an agent certificate (--e2ee-cert,
// --acme-domain) and passthrough hide the visit from the relay and are
// refused; --share-login-allow needs --share-login.
func TestShareLoginFlags(t *testing.T) {
	machinetest.EnrolledGuard(t)
	for _, args := range [][]string{
		{"3000", "--acme-domain", "app.example.com", "--share-login"},
		{"https://localhost:8443", "--mode", "passthrough", "--share-login"},
		{"3000", "--mode", "inspectable", "--share-login-allow", "bob@example.com"},
	} {
		if _, err := ParseHTTPArgs(args, io.Discard); err == nil || !strings.Contains(err.Error(), "share-login") {
			t.Errorf("ParseHTTPArgs(%q) = %v, want a --share-login refusal", args, err)
		}
	}
	for _, args := range [][]string{
		{"3000", "--share-login"},
		{"3000", "--mode", "verified", "--share-login"},
		{"3000", "--mode", "inspectable", "--share-login", "--share-login-allow", "bob@example.com, carol@example.com"},
	} {
		if cfg, err := ParseHTTPArgs(args, io.Discard); err != nil || !cfg.ShareLogin {
			t.Errorf("ParseHTTPArgs(%q) = %v: a relay-terminated share takes --share-login", args, err)
		}
	}
}

// TestRequestShareURLLogin: the share request carries the sign-in rule.
func TestRequestShareURLLogin(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = io.WriteString(w, `{"url":"https://c.example/","code":"c","policy":{"login":true,"login_allow":["bob@example.com"]}}`)
	}))
	defer srv.Close()
	r := RequestShareURL(t.Context(), &Config{HTTPAddr: srv.URL, ShareLogin: true, ShareLoginAllow: "Bob@example.com, carol@example.com"})
	if r.URL == "" || got["login"] != true {
		t.Fatalf("share request body %v, result %+v", got, r)
	}
	if allow, _ := got["login_allow"].([]any); len(allow) != 2 || allow[0] != "Bob@example.com" {
		t.Fatalf("login_allow = %v", got["login_allow"])
	}
	var b strings.Builder
	printShareIssueDetails(&b, r)
	if !strings.Contains(b.String(), "Sign-in") || !strings.Contains(b.String(), "bob@example.com") {
		t.Fatalf("share details do not show the sign-in rule:\n%s", b.String())
	}
}

// A relay without share sign-in ignores login and issues an open link: the
// CLI never shows it.
func TestRequestShareURLLoginOldRelay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"url":"https://c.example/","code":"c","policy":{"preset":"public"}}`)
	}))
	defer srv.Close()
	r := RequestShareURL(t.Context(), &Config{HTTPAddr: srv.URL, ShareLogin: true})
	if r.URL != "" || r.Err == nil || !strings.Contains(r.Err.Error(), "does not support share sign-in") {
		t.Fatalf("result %+v", r)
	}
}

// TestShareRequestSaysWhereTLSEnds: a share whose TLS ends on the agent (its
// certificate, a service's own, or the local service's in passthrough)
// asks "e2ee", so the relay names its URL on the SNI passthrough; any other
// does not, and the relay ends its TLS: a passthrough URL for an agent
// that ends no TLS reset its visitors.
func TestShareRequestSaysWhereTLSEnds(t *testing.T) {
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = append(got, body)
		_, _ = io.WriteString(w, `{"url":"https://c.example/","code":"c"}`)
	}))
	defer srv.Close()
	for name, tc := range map[string]struct {
		cfg  Config
		e2ee bool
	}{
		"relay ends it":   {cfg: Config{E2EE: true}},
		"agent cert":      {cfg: Config{E2EECert: "a.pem", E2EEKey: "a.key"}, e2ee: true},
		"acme":            {cfg: Config{ACMEDomain: "app.example.com"}, e2ee: true},
		"tls passthrough": {cfg: Config{TLSPassthrough: true}, e2ee: true},
	} {
		got = nil
		cfg := tc.cfg
		cfg.HTTPAddr = srv.URL
		if r := RequestShareURL(t.Context(), &cfg); r.URL == "" || len(got) != 1 {
			t.Fatalf("%s: result %+v, requests %v", name, r, got)
		}
		if e2ee := got[0]["e2ee"] == true; e2ee != tc.e2ee {
			t.Errorf("%s: request %v, want e2ee %v", name, got[0], tc.e2ee)
		}
	}
	got = nil
	requestServiceShares(&Config{HTTPAddr: srv.URL, Services: []ServiceSpec{
		{Name: "plain", Share: true}, {Name: "sealed", Share: true, E2EECert: "s.pem", E2EEKey: "s.key"},
	}}, func(c *Config) ShareIssueResult { return RequestShareURL(t.Context(), c) }, func(*Config, ShareIssueResult) {})
	if len(got) != 2 || got[0]["e2ee"] == true || got[1]["e2ee"] != true {
		t.Fatalf("service share requests %v: want e2ee only for the service with its own certificate", got)
	}
}
