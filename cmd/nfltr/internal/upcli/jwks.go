// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
)

// checkIdentityJWKS: identity_jwks: is a host:port, for a file with a
// service of identity: http (whose assertions its key set verifies).
func checkIdentityJWKS(f *File) error {
	if f.IdentityJWKS == "" {
		return nil
	}
	if _, port, err := net.SplitHostPort(f.IdentityJWKS); err != nil || port == "" {
		return &ConfigError{Key: "identity_jwks", Msg: "want host:port (an address apps beyond loopback reach)"}
	}
	if jwksOrg(f) == nil {
		return &ConfigError{Key: "identity_jwks", Msg: "identity_jwks serves the key of identity: http's assertions; no service here has identity: http"}
	}
	return nil
}

// jwksOrg is the organisation identity of f's identity: http services
// (the machine's one), nil for none.
func jwksOrg(f *File) agent.Org {
	if f.Identity == nil {
		return nil
	}
	i := slices.IndexFunc(f.Identity.Services, func(s tunnelcli.ServiceSpec) bool { return s.Identity == agent.IdentityHTTP })
	if i < 0 {
		return nil
	}
	return f.Identity.Services[i].Org
}

// serveJWKS serves org's key set (agent.JWKSHandler, at agent.JWKSPath)
// on addr until ctx ends; it returns the address it listens on. On a
// loopback address it serves plain HTTP; on any other, HTTPS only, under
// this machine's organisation certificate (which an app checks against the
// organisation's root, server name orgid.MachineDNS): a key set fetched
// over plain HTTP across a network is one an attacker on the path can
// replace with its own, and then forge every assertion
// (mutant jwks-plain-beyond-loopback).
func serveJWKS(ctx context.Context, addr string, org agent.Org) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("identity_jwks %s: %w", addr, err)
	}
	srv := &http.Server{Handler: agent.JWKSHandler(org), ReadHeaderTimeout: 10 * time.Second}
	serve := func() error { return srv.Serve(ln) }
	if !loopbackHost(addr) {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return org.Certificate() }}
		serve = func() error { return srv.ServeTLS(ln, "", "") }
	}
	go func() { _ = serve() }()
	context.AfterFunc(ctx, func() { _ = srv.Close() })
	return ln.Addr(), nil
}

// loopbackHost: addr's host is localhost or a loopback IP.
func loopbackHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
