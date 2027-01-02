// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/presenceclient"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// Presence reads the presence API of the relay at server (its HTTP
// address; pinCert as --cert-sha256) with the sessions' own credential:
// clientCert, else the machine certificate (machinecli.For) on
// machinecli.Transport (machinecred's, whose connections close before the
// certificate they presented expires; guards
// TestPresenceConnectionClosesByTheCertificatesEnd and
// TestPresenceOfARefusedExpiredCertificateIsAnAuthError).
func Presence(server string, useTLS bool, pinCert string, clientCert *tls.Certificate) presenceclient.Get {
	scheme, plain := "http://", &http.Transport{Proxy: http.ProxyFromEnvironment}
	var transport http.RoundTripper = plain
	if useTLS {
		cfg := relayTLSConfig(server, pinCert)
		scheme, plain.TLSClientConfig = "https://", cfg
		switch machine := machinecli.For(server, useTLS, false); {
		case clientCert != nil:
			cfg.Certificates = []tls.Certificate{*clientCert}
		case cliutil.TokenFile() != "": // the token rides on each request
		case machine != nil:
			transport = machinecli.Transport(machine, cfg)
		}
	}
	client := relaytrust.Client(&http.Client{Transport: transport, Timeout: presenceclient.MaxWait + 10*time.Second})
	base := scheme + strings.TrimSuffix(server, "/")
	return func(ctx context.Context, path string) ([]byte, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, 0, err
		}
		if cliutil.TokenFile() != "" && clientCert == nil {
			tok, _ := cliutil.Token()
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if errors.Is(err, syscall.ECONNREFUSED) { // nothing listens: the relay and the fix, not Go's dial error
			return nil, 0, cliutil.RelayUnreachable(err, server)
		}
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close() //nolint:errcheck
		data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		return data, resp.StatusCode, err
	}
}
