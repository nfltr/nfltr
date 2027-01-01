// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relayoutage

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestThrottledResendsAfterRetryAfter (G-C1): a relay that throttles a
// request (429, e.g. share issuance under the pre-auth limit) answered before
// handling it, so the request is resent, body and all, after its Retry-After.
// `nfltr http` used to print no share URL: 150 tunnels started at once lost
// theirs.
func TestThrottledResendsAfterRetryAfter(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if calls.Add(1) < 3 {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	client := &http.Client{Transport: Throttled(nil)}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"ttl":"1h"}`))
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != `{"ttl":"1h"}` || calls.Load() != 3 {
		t.Fatalf("got %d %q after %d calls; want 200 echoing the body after 3", resp.StatusCode, body, calls.Load())
	}
	if waited := time.Since(start); waited < 2*time.Second {
		t.Fatalf("resent after %s; want each Retry-After (1 s) honoured", waited)
	}
}

// TestThrottledReturnsTheRefusalItCannotWaitOut: a Retry-After past the
// request's deadline is returned at once, so the caller reports it.
func TestThrottledReturnsTheRefusalItCannotWaitOut(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, nil)
	start := stalltest.Start(t)
	resp, err := (&http.Client{Transport: Throttled(nil)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || calls.Load() != 1 || start.Ran() > time.Second {
		t.Fatalf("got %d after %d calls in %s; want the 429 at once", resp.StatusCode, calls.Load(), start.Ran())
	}
}

type answers func(*http.Request) (*http.Response, error)

func (f answers) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestThrottledWaitsAtLeastASecond: no Retry-After makes the client resend
// without a pause: 0 and a date gone by wait 1 s, and one too long to wait
// for, however long, returns the 429 after one request.
func TestThrottledWaitsAtLeastASecond(t *testing.T) {
	t.Parallel()
	for after, resent := range map[string]bool{
		"0":                             true,
		"-1":                            true,
		"soon":                          true,
		"Mon, 02 Jan 1995 15:04:05 GMT": true,
		"121":                           false,
		"9223372037":                    false, // seconds that overflow a Duration
		"18446744074":                   false, // and that come out small and positive
		"9223372036854775807":           false,
		"99999999999999999999999":       false, // and no int64
		"Mon, 02 Jan 2995 15:04:05 GMT": false,
	} {
		t.Run(after, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var at []time.Time
				base := answers(func(*http.Request) (*http.Response, error) {
					at = append(at, time.Now())
					if len(at) == 3 {
						return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
					}
					return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {after}}, Body: http.NoBody}, nil
				})
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://relay.example", nil)
				resp, err := Throttled(base).RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				if !resent {
					if len(at) != 1 || resp.StatusCode != http.StatusTooManyRequests {
						t.Fatalf("%d requests, answer %d; want the 429 after one", len(at), resp.StatusCode)
					}
					return
				}
				if len(at) != 3 || at[1].Sub(at[0]) != time.Second || at[2].Sub(at[1]) != time.Second {
					t.Fatalf("requests at %v; want three, 1 s apart", at)
				}
			})
		})
	}
}
