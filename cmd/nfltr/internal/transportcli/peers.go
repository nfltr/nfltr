// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package transportcli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/relay/client/relayoutage"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
)

// FetchConnectedPeers queries the server's /api/v1/my/agents endpoint and
// returns agents owned by the authenticated user.
func FetchConnectedPeers(server string, useTLS bool) ([]map[string]any, error) {
	return fetchConnectedPeersWithRetry(server, useTLS, retryTransient5xxSleep)
}

func fetchConnectedPeersWithRetry(server string, useTLS bool, sleep func(time.Duration)) ([]map[string]any, error) {
	const maxAttempts = 3
	backoffs := []time.Duration{500 * time.Millisecond, time.Second}
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		peers, err := fetchConnectedPeersOnce(server, useTLS)
		if err == nil {
			return peers, nil
		}
		if !cliutil.IsTransient5xxError(err) {
			return nil, err
		}
		lastErr = err
		if attempt < maxAttempts && sleep != nil {
			sleep(backoffs[attempt-1])
		}
	}
	return nil, fmt.Errorf("fetch connected peers retries exhausted after %d attempts: %w", maxAttempts, lastErr)
}

func fetchConnectedPeersOnce(server string, useTLS bool) ([]map[string]any, error) {
	client := &http.Client{Timeout: 10 * time.Second, Transport: relayoutage.Throttled(nil)}
	if mc := machinecli.For(server, useTLS, false); mc != nil {
		client = machinecli.HTTPClient(mc) // this machine's certificate is the credential
		client.Timeout = 10 * time.Second
	}
	return fetchConnectedPeersFromBaseURL(cliutil.RelayHTTPBaseURL(server, useTLS, os.Getenv), client)
}

func fetchConnectedPeersFromBaseURL(baseURL string, client *http.Client) ([]map[string]any, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, Transport: relayoutage.Throttled(nil)}
	}
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/my/agents", nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	resp, err := relaytrust.Client(client).Do(req)
	if err != nil {
		return nil, fmt.Errorf("server unreachable: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}

	var agents []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&agents); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return agents, nil
}

// suggestPeers prints a "did you mean?" hint when a peer is not found.
