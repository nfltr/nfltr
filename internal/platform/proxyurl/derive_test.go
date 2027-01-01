// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package proxyurl

import "testing"

func TestIsHostedRelay(t *testing.T) {
	for addr, want := range map[string]bool{
		HostedRelayServer:             true,
		"nfltr.xyz":                   true,
		"https://nfltr.xyz/":          true,
		"https://swift-bay.nfltr.xyz": true,
		"RELAY.NFLTR.XYZ.:443":        true,
		"relay.lan:8443":              false,
		"https://relay:8444":          false,
		"127.0.0.1:50051":             false,
		"nfltr.xyz.evil.example:443":  false,
		"notnfltr.xyz":                false,
		"":                            false,
	} {
		if got := IsHostedRelay(addr); got != want {
			t.Errorf("IsHostedRelay(%q) = %v, want %v", addr, got, want)
		}
	}
}
