// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRequestShareURL_SendsPresetAndParsesPolicy(t *testing.T) {
	t.Parallel()

	var gotBody map[string]any
	var gotAgentID string
	errCh := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			errCh <- fmt.Errorf("method = %s, want POST", r.Method)
			return
		}
		gotAgentID = r.Header.Get("X-Agent-Id")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ShareIssueResult{
			URL:           "https://swift-bay.example.com/",
			Expires:       "2026-01-02T03:04:05Z",
			Preset:        "review",
			AccessLabel:   "Review Share",
			AccessSummary: "browser-friendly Basic Auth",
			Policy: &shareIssuePolicy{
				BasicAuth: "review:secret123",
				Preset:    "review",
				ExpiresAt: "2026-01-02T03:04:05Z",
			},
		})
	}))
	defer server.Close()

	got := RequestShareURL(t.Context(), &Config{
		HTTPAddr:    server.URL,
		AgentID:     "agent-review",
		SharePreset: "review",
		ShareTTL:    "45m",
	})

	if got.URL != "https://swift-bay.example.com/" {
		t.Fatalf("URL = %q, want %q", got.URL, "https://swift-bay.example.com/")
	}
	if got.Policy == nil || got.Policy.BasicAuth != "review:secret123" {
		t.Fatalf("Policy = %#v, want generated review auth", got.Policy)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("handler error = %v", err)
	}
	if gotAgentID != "agent-review" {
		t.Fatalf("X-Agent-Id = %q, want %q", gotAgentID, "agent-review")
	}
	if gotBody["preset"] != "review" {
		t.Fatalf("preset body = %#v, want %q", gotBody["preset"], "review")
	}
	if gotBody["ttl"] != "45m" {
		t.Fatalf("ttl body = %#v, want %q", gotBody["ttl"], "45m")
	}
}

// TestRequestShareURLRetriesAThrottledIssue (G-C1): many tunnels starting
// from one address hit the relay's pre-auth limit; the share is issued after
// the 429's Retry-After instead of the command printing no URL.
func TestRequestShareURLRetriesAThrottledIssue(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		_ = json.NewEncoder(w).Encode(ShareIssueResult{URL: "https://swift-bay.example.com/"})
	}))
	defer server.Close()

	issue := RequestShareURL(t.Context(), &Config{HTTPAddr: server.URL, AgentID: "a", ShareTTL: "1h"})
	if issue.URL != "https://swift-bay.example.com/" || calls.Load() != 2 {
		t.Fatalf("URL %q after %d calls (err %v); want the share issued on the second call", issue.URL, calls.Load(), issue.Err)
	}
}

// TestShareRequestIsAskedAgainAfterASleep: a machine that sleeps, or
// stalls, for the wait for the relay's answer (8 s) asks again, and its
// tunnel has its URL. Before, nfltr up ended with "did not start: no share
// URL ... timeout awaiting response headers; stopped all services". A relay
// that never answers is asked twice, no more.
func TestShareRequestIsAskedAgainAfterASleep(t *testing.T) {
	t.Parallel()
	for name, silent := range map[string]int32{"one answer lost": 1, "none comes": 99} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var asked atomic.Int32
			var bodies sync.Map
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				bodies.Store(string(b), true)
				if asked.Add(1) <= silent {
					<-r.Context().Done() // the client gave the wait up
					return
				}
				_, _ = io.WriteString(w, `{"url":"https://again.example","code":"again"}`)
			}))
			t.Cleanup(server.Close)
			got := RequestShareURL(t.Context(), &Config{HTTPAddr: server.URL, AgentID: "a", ShareTTL: "1h"})
			if want := map[int32]string{1: "https://again.example", 99: ""}[silent]; got.URL != want || (got.Err == nil) != (want != "") {
				t.Errorf("%q, %v; want %q", got.URL, got.Err, want)
			}
			if _, ok := bodies.Load(`{"ttl":"1h"}`); asked.Load() != 2 || !ok {
				t.Errorf("asked %d times, want 2, each with the whole request", asked.Load())
			}
		})
	}
}
