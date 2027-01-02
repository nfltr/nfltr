// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relayoutage

import (
	"context"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

const (
	shareClientTimeout = 20 * time.Second
	shareHeaderTimeout = 8 * time.Second
)

// ShareClient is the HTTP client of a tunnel's share request (POST
// /api/v1/share; nfltr http/share/serve, pkg/agent, tunnel-agent). It resends
// a request the relay throttles (Throttled). It trusts a private relay's
// pinned certificate (relaytrust.PinEnv) as the gRPC connection does: it is
// built at each call, from the pin as it is then. It keeps no
// connection: a share is issued once per agent connection, and a kept one
// held relay memory for every agent (2 goroutines and about 16 KiB) until the
// relay's idle timeout.
func ShareClient() *http.Client { return shareClient(nil) }

// shareClient is ShareClient dialing with dial (nil: the default dialer).
func shareClient(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	return relaytrust.Client(&http.Client{
		Timeout: shareClientTimeout,
		Transport: Throttled(&http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dial,
			TLSClientConfig:       relaytrust.WithPin(nil, os.Getenv(relaytrust.PinEnv)),
			ForceAttemptHTTP2:     true,
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: shareHeaderTimeout,
		}),
	})
}
