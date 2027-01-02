// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import "testing"

func TestLocalListenAddrBindsLoopbackUnlessAHostIsNamed(t *testing.T) {
	for in, want := range map[string]string{
		":0":           "127.0.0.1:0",
		":2222":        "127.0.0.1:2222",
		"0.0.0.0:2222": "0.0.0.0:2222",
		"[::]:1080":    "[::]:1080",
		"10.0.0.5:22":  "10.0.0.5:22",
		"bogus":        "bogus", // left for net.Listen to reject
	} {
		if got := LocalListenAddr(in); got != want {
			t.Errorf("LocalListenAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseGRPCServerNeverDefaultsAGivenAddress(t *testing.T) {
	for _, tc := range []struct {
		in   string
		host string
		port int
	}{
		{"", "a-test-must-name-its-relay.invalid", 443}, // the hosted relay, but in a test (cliconfig.DefaultRelay)
		{"nfltr.xyz:443", "nfltr.xyz", 443},
		{"127.0.0.1:51234", "127.0.0.1", 51234},
		{"http://127.0.0.1:51234", "127.0.0.1", 51234},
		{"https://relay.example/", "relay.example", 443},
		{"relay.example", "relay.example", 443},
		{"[::1]:9090", "::1", 9090},
	} {
		host, port := ParseGRPCServer(tc.in)
		if host != tc.host || port != tc.port {
			t.Errorf("ParseGRPCServer(%q) = %s, %d; want %s, %d", tc.in, host, port, tc.host, tc.port)
		}
	}
}
