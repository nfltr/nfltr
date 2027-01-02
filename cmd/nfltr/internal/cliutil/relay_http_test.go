// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import "testing"

func TestRelayHTTPBaseURL(t *testing.T) {
	env := func(proxy string) func(string) string {
		return func(k string) string {
			if k == "NFLTR_PROXY_URL" {
				return proxy
			}
			return ""
		}
	}
	for _, tc := range []struct {
		server, proxy string
		tls           bool
		want          string
	}{
		{"http://127.0.0.1:51234", "", false, "http://127.0.0.1:51234"},
		{"https://relay.example/", "", true, "https://relay.example"},
		{"http://127.0.0.1:51234", "http://other:1", false, "http://127.0.0.1:51234"},
		{"127.0.0.1:50051", "http://127.0.0.1:51234/", false, "http://127.0.0.1:51234"},
		{"nfltr.xyz:443", "", true, "https://nfltr.xyz"},
		{"relay.lan:8444", "", true, "https://relay.lan:8444"},
		{"relay.lan:9090", "", false, "http://relay.lan:9090"},
	} {
		if got := RelayHTTPBaseURL(tc.server, tc.tls, env(tc.proxy)); got != tc.want {
			t.Errorf("RelayHTTPBaseURL(%q, tls=%v, proxy=%q) = %q, want %q", tc.server, tc.tls, tc.proxy, got, tc.want)
		}
	}
}

func TestRelayIsHosted(t *testing.T) {
	envOf := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	for _, tc := range []struct {
		env    map[string]string
		hosted bool
	}{
		{nil, true},
		{map[string]string{"NFLTR_SERVER": "nfltr.xyz:443"}, true},
		{map[string]string{"NFLTR_SERVER": "relay.lan:8443"}, false},
		{map[string]string{"NFLTR_PROXY_URL": "https://relay.lan:8444"}, false},
		{map[string]string{"NFLTR_SERVER": "relay.lan:8443", "NFLTR_PROXY_URL": "https://nfltr.xyz"}, false},
	} {
		if got := RelayIsHosted(envOf(tc.env)); got != tc.hosted {
			t.Errorf("RelayIsHosted(%v) = %v, want %v", tc.env, got, tc.hosted)
		}
	}
}
