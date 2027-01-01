// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"net"
	"strconv"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/proxyurl"
)

// RelayHTTPBaseURL is the relay's HTTP API base URL for a configured server:
// server itself when it is an http(s) URL, else NFLTR_PROXY_URL, else the
// server's own address, which serves HTTP on the same port as gRPC
// (nfltr.xyz:443 -> https://nfltr.xyz; relay.lan:8444 without TLS ->
// http://relay.lan:8444). An HTTP server value is never parsed as
// host:port, which once sent the API key to http://nfltr.xyz:8080. getenv
// is injected so callers and tests need not touch the process environment.
func RelayHTTPBaseURL(server string, useTLS bool, getenv func(string) string) string {
	server = strings.TrimSpace(server)
	if strings.HasPrefix(server, "http://") || strings.HasPrefix(server, "https://") {
		return strings.TrimRight(server, "/")
	}
	if proxy := strings.TrimSpace(getenv("NFLTR_PROXY_URL")); proxy != "" {
		return strings.TrimRight(proxy, "/")
	}
	host, port := ParseGRPCServer(server)
	if useTLS && port == 443 {
		return "https://" + host
	}
	scheme := "http://"
	if useTLS {
		scheme = "https://"
	}
	return scheme + net.JoinHostPort(host, strconv.Itoa(port))
}

// RelayIsHosted reports whether the relay commands use without a flag is the
// hosted one: NFLTR_SERVER, else NFLTR_PROXY_URL (nfltr's
// main exports a saved `nfltr login --relay` as NFLTR_SERVER before any
// command runs); none of them means the hosted default. Hosted-only defaults
// (a public STUN server) apply only then.
func RelayIsHosted(getenv func(string) string) bool {
	for _, k := range []string{"NFLTR_SERVER", "NFLTR_PROXY_URL"} {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return proxyurl.IsHostedRelay(v)
		}
	}
	return true
}
