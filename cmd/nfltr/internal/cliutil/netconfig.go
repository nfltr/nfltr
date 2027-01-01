// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// ParseGRPCServer splits a "host:port" address into its host and port
// components. An empty addr is the hosted relay, nfltr.xyz:443; a
// missing or non-numeric port is 443. A scheme (http://host:port) is
// dropped. A non-empty addr never becomes the hosted relay: that once sent
// an HTTP NFLTR_SERVER's API key to nfltr.xyz.
func ParseGRPCServer(addr string) (string, int) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = cliconfig.DefaultRelay()
	}
	if _, rest, ok := strings.Cut(addr, "://"); ok {
		addr = strings.TrimRight(rest, "/")
	}
	host, port := addr, 443
	if h, p, err := net.SplitHostPort(addr); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	return host, port
}

// LocalListenAddr is the address a local forwarder binds for listen: a
// host-less ":PORT" binds 127.0.0.1 (as `ssh -L` does), so a plaintext local
// endpoint is reachable from another machine only when the user names a
// host such as 0.0.0.0.
func LocalListenAddr(listen string) string {
	if host, port, err := net.SplitHostPort(listen); err == nil && host == "" {
		return net.JoinHostPort(LocalhostIP, port)
	}
	return listen
}

// ParseLabels converts a "key=value,key=value" string into a map.
// Empty input returns nil. Invalid entries (missing =) are silently skipped.
func ParseLabels(s string) map[string]string {
	if s == "" {
		return nil
	}
	m := make(map[string]string)
	for pair := range strings.SplitSeq(s, ",") {
		kv := strings.SplitN(strings.TrimSpace(pair), "=", 2)
		if len(kv) == 2 && kv[0] != "" {
			m[kv[0]] = kv[1]
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// BuildMTLSConfig creates a *tls.Config for mutual TLS.
// The agent presents its client certificate and validates the server against
// the CA bundle. When caFile is empty, the system certificate pool is used,
// or the saved relay pin (relaytrust.PinEnv) when one is set, as every
// other client does.
func BuildMTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client cert: %w", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2"},
	}
	if caFile != "" {
		caCert, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("no valid certs in CA file")
		}
		tlsCfg.RootCAs = pool
		return tlsCfg, nil
	}
	return relaytrust.WithPin(tlsCfg, os.Getenv(relaytrust.PinEnv)), nil
}
