// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package proxyurl names the hosted relay and the CLI's local --proxy-url
// default, and tells whether an address is the hosted relay.
package proxyurl

import (
	"net"
	"strings"
)

// HostedRelayServer is the hosted relay's address, the one default of
// every nfltr --server flag: its one port serves gRPC, the agent link and
// HTTP (tunnels, the task API).
const HostedRelayServer = "nfltr.xyz:443"

// LocalHTTPProxyDefault is the CLI default for --proxy-url when NFLTR_PROXY_URL
// is unset (matches nfltr orch / nfltr mcp).
const LocalHTTPProxyDefault = "http://localhost:8080"

// hostedDomain is the hosted relay's domain: relay addresses only. Share
// and agent URLs are the relay's to build (its http.content_domain); the client prints the URL the relay answers.
const hostedDomain = "nfltr.xyz"

// IsHostedRelay reports whether addr (host, host:port or a URL) names the
// hosted service. Defaults that only make sense there (a public STUN
// server, the hosted api-origin probe) apply only
// when the relay in use is hosted; with your own relay nothing reaches out
// to nfltr.xyz or a third party on its own.
func IsHostedRelay(addr string) bool {
	addr = strings.TrimSpace(addr)
	if _, rest, ok := strings.Cut(addr, "://"); ok {
		addr = rest
	}
	addr, _, _ = strings.Cut(addr, "/")
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == hostedDomain || strings.HasSuffix(host, "."+hostedDomain)
}
