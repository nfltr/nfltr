// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"strings"
	"testing"
)

func TestExpandTarget_PortOnly(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"8080", "http://localhost:8080"},
		{"3000", "http://localhost:3000"},
		{"443", "http://localhost:443"},
	}
	for _, tc := range cases {
		got := expandTarget(tc.input)
		if got != tc.want {
			t.Errorf("expandTarget(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestExpandTarget_FullURL(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"http://localhost:8080", "http://localhost:8080"},
		{"https://myapp.local:3000", "https://myapp.local:3000"},
	}
	for _, tc := range cases {
		got := expandTarget(tc.input)
		if got != tc.want {
			t.Errorf("expandTarget(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestExpandTarget_HostPort(t *testing.T) {
	got := expandTarget("myhost:3000")
	want := "http://myhost:3000"
	if got != want {
		t.Errorf("expandTarget(myhost:3000) = %q, want %q", got, want)
	}
}

func TestExpandRoute_PortOnly(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"/api=3000", "api=http://localhost:3000"},
		{"api=3000", "api=http://localhost:3000"},
		{"/ws=4000", "ws=http://localhost:4000"},
	}
	for _, tc := range cases {
		got := expandRoute(tc.input)
		if got != tc.want {
			t.Errorf("expandRoute(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestExpandRoute_FullURL(t *testing.T) {
	got := expandRoute("/api=http://backend:3000")
	want := "api=http://backend:3000"
	if got != want {
		t.Errorf("expandRoute(/api=http://backend:3000) = %q, want %q", got, want)
	}
}

func TestExpandRoute_HostPort(t *testing.T) {
	got := expandRoute("/api=backend:3000")
	want := "api=http://backend:3000"
	if got != want {
		t.Errorf("expandRoute(/api=backend:3000) = %q, want %q", got, want)
	}
}

func TestExpandRoute_NoEquals(t *testing.T) {
	got := expandRoute("invalid")
	if got != "invalid" {
		t.Errorf("expandRoute(invalid) = %q, want %q", got, "invalid")
	}
}

func TestStringSlice(t *testing.T) {
	var s StringSlice
	if err := s.Set("a"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("b"); err != nil {
		t.Fatal(err)
	}
	if len(s) != 2 {
		t.Fatalf("len=%d, want 2", len(s))
	}
	if s[0] != "a" || s[1] != "b" {
		t.Errorf("got %v, want [a b]", s)
	}
	str := s.String()
	if str != "a, b" {
		t.Errorf("String() = %q, want %q", str, "a, b")
	}
}

func TestApplyHTTPModeSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		cfg           *Config
		mode          string
		explicitFlags map[string]bool
		wantE2EE      bool
		wantErr       string
	}{
		{
			name:     "verified enables e2ee",
			cfg:      &Config{},
			mode:     "verified",
			wantE2EE: true,
		},
		{
			name:     "inspectable disables default e2ee",
			cfg:      &Config{E2EE: true},
			mode:     "inspectable",
			wantE2EE: false,
		},
		{
			name:          "verified conflicts with explicit e2ee false",
			cfg:           &Config{},
			mode:          "verified",
			explicitFlags: map[string]bool{"e2ee": true},
			wantErr:       "conflicts with --e2ee=false",
		},
		{
			name:          "inspectable conflicts with explicit e2ee true",
			cfg:           &Config{E2EE: true},
			mode:          "inspectable",
			explicitFlags: map[string]bool{"e2ee": true},
			wantErr:       "conflicts with --e2ee=true",
		},
		{
			name:          "inspectable conflicts with acme",
			cfg:           &Config{},
			mode:          "inspectable",
			explicitFlags: map[string]bool{"acme-domain": true},
			wantErr:       "cannot be combined",
		},
		{
			name:    "invalid mode rejected",
			cfg:     &Config{},
			mode:    "unknown",
			wantErr: "invalid --mode",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := ApplyHTTPModeSelection(tc.cfg, tc.mode, tc.explicitFlags)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("applyHTTPModeSelection error = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("applyHTTPModeSelection returned error: %v", err)
			}
			if tc.cfg.E2EE != tc.wantE2EE {
				t.Fatalf("cfg.E2EE = %v, want %v", tc.cfg.E2EE, tc.wantE2EE)
			}
		})
	}
}

// The share request and the printed browse URL go to the relay's HTTP URL
// (NFLTR_PROXY_URL, which `nfltr login --relay --proxy-url` exports), not
// to port 443 of the gRPC host: a relay of your own serves HTTPS elsewhere.
func TestTunnelHTTPURLsHonourProxyURL(t *testing.T) {
	cfg := &Config{Server: "relay.lan:8443", TLS: true, AgentID: "admin.web"}
	t.Setenv("NFLTR_PROXY_URL", "")
	if got := DefaultHTTPBase(cfg); got != "https://relay.lan:8443" { // one port: HTTP on the agents' host:port
		t.Fatalf("derived base = %q", got)
	}
	t.Setenv("NFLTR_PROXY_URL", "https://relay.lan:8444/")
	if got := DefaultHTTPBase(cfg); got != "https://relay.lan:8444" {
		t.Fatalf("base = %q, want the proxy URL", got)
	}
	if got := buildTunnelURL(cfg); got != "https://relay.lan:8444/browse/admin.web/" {
		t.Fatalf("tunnel URL = %q", got)
	}
}

// --mode passthrough: the agent forwards the TLS bytes to the service's
// host:port and ends no TLS itself; anything that must read requests is refused.
func TestApplyTLSPassthrough(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		target, wantTarget, wantAddr string
	}{
		{expandTarget("8443"), "https://localhost:8443", "localhost:8443"},
		{"https://127.0.0.1:8443", "https://127.0.0.1:8443", "127.0.0.1:8443"},
		{"https://svc.internal", "https://svc.internal", "svc.internal:443"},
	} {
		cfg := &Config{E2EE: true} // the default
		got, err := applyTLSPassthrough(cfg, tc.target, false, map[string]bool{"mode": true})
		if err != nil || got != tc.wantTarget || cfg.TCPForwardAddr != tc.wantAddr || cfg.E2EE || !cfg.TLSPassthrough {
			t.Errorf("%s: target %q, %+v, %v", tc.target, got, cfg, err)
		}
	}
	for name, tc := range map[string]struct {
		cfg      Config
		reads    bool
		explicit map[string]bool
	}{
		"explicit e2ee": {Config{E2EE: true}, false, map[string]bool{"e2ee": true}},
		"e2ee cert":     {Config{E2EECert: "c.pem"}, false, nil},
		"acme":          {Config{ACMEDomain: "x.example"}, false, nil},
		"basic auth":    {Config{BasicAuth: "a:b"}, false, nil},
		"route":         {Config{}, true, nil},
	} {
		cfg := tc.cfg
		if _, err := applyTLSPassthrough(&cfg, "https://localhost:8443", tc.reads, tc.explicit); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// --route, --record and --intercept read requests, which end-to-end TLS hides
// from the relay and the agent's router: they need inspectable mode, never a
// silent no-op.
func TestCheckReadsRequests(t *testing.T) {
	for _, tc := range []struct {
		name    string
		routes  []string
		cfg     Config
		wantErr string
	}{
		{"nothing, e2ee", nil, Config{E2EE: true}, ""},
		{"all, inspectable", []string{"/api=3000"}, Config{Record: true, Intercept: true}, ""},
		{"route, e2ee", []string{"/api=3000"}, Config{E2EE: true}, "--route"},
		{"record, e2ee", nil, Config{E2EE: true, Record: true}, "--record"},
		{"intercept, e2ee", nil, Config{E2EE: true, Intercept: true}, "--intercept"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			err := checkReadsRequests(tc.routes, &cfg)
			if (err != nil) != (tc.wantErr != "") {
				t.Fatalf("checkReadsRequests = %v, want error mentioning %q", err, tc.wantErr)
			}
			if err != nil && (!strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "--mode inspectable")) {
				t.Fatalf("error must name %s and the fix: %v", tc.wantErr, err)
			}
		})
	}
}
