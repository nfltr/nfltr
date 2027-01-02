// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// TestShareCheckWait: a share is checked a second past the end the relay
// stated (it states it to the second), never sooner than shareCheckMin (no
// busy loop near or past an end), and failed checks back off from
// shareRetryFirst, doubling up to shareRetryMax.
func TestShareCheckWait(t *testing.T) {
	now := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name    string
		expires time.Time
		failed  int
		want    time.Duration
	}{
		{"24h share", now.Add(24 * time.Hour), 0, 24*time.Hour + time.Second},
		{"40s share", now.Add(40 * time.Second), 0, 41 * time.Second},
		{"just over", now.Add(-500 * time.Millisecond), 0, shareCheckMin},
		{"long over", now.Add(-time.Hour), 0, shareCheckMin},
		{"first failure", now.Add(time.Hour), 1, shareRetryFirst},
		{"second failure", now.Add(time.Hour), 2, 2 * shareRetryFirst},
		{"third failure", now.Add(time.Hour), 3, 4 * shareRetryFirst},
		{"many failures", now.Add(time.Hour), 40, shareRetryMax},
	} {
		if got := shareCheckWait(now, c.expires, c.failed); got != c.want {
			t.Errorf("%s: wait %s, want %s", c.name, got, c.want)
		}
	}
}

// TestWatchShare: watchShare checks the share when its end passes, follows
// a later end (visits moved it), retries a failed check, reports the share
// expired once the relay answers another code, and returns then or when
// its context ends.
func TestWatchShare(t *testing.T) {
	share := func(code string, in time.Duration) ShareIssueResult {
		return ShareIssueResult{URL: "https://" + code + ".share.test/", Code: code,
			Expires: time.Now().Add(in).UTC().Format(time.RFC3339)}
	}
	answers := []ShareIssueResult{share("a", time.Second), {Err: errors.New("relay away")}, share("b", time.Hour)}
	calls, expired := 0, 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchShare(context.Background(), share("a", 0), func() ShareIssueResult {
			calls++
			return answers[calls-1]
		}, func() { expired++ })
	}()
	select {
	case <-done:
	case <-stalltest.After(20 * time.Second):
		t.Fatal("watchShare did not return after the relay answered another code")
	}
	if calls != 3 || expired != 1 {
		t.Fatalf("checks %d, expired reported %d; want 3 and 1", calls, expired)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() {
		defer close(done)
		watchShare(ctx, share("a", time.Hour), func() ShareIssueResult { t.Error("checked before the end"); return ShareIssueResult{} }, func() {})
	}()
	cancel()
	select {
	case <-done:
	case <-stalltest.After(5 * time.Second):
		t.Fatal("watchShare did not return after its context ended")
	}
}

// TestRenewalConfigKeepsIssuedCredentials: asking for a share again sends
// the credentials the relay issued (generated ones included), so it never
// rotates them under a visitor.
func TestRenewalConfigKeepsIssuedCredentials(t *testing.T) {
	cfg := &Config{SharePreset: "webhook", ShareTTL: "2h"}
	got := renewalConfig(cfg, ShareIssueResult{Policy: &shareIssuePolicy{
		BasicAuth: "review:abc", BearerToken: "tok", RequiredHeaders: map[string]string{"X-Nfltr-Webhook": "s3"},
	}})
	if got.ShareAuth != "review:abc" || got.ShareBearer != "tok" || len(got.ShareHeaders) != 1 || got.ShareHeaders[0] != "X-Nfltr-Webhook=s3" || got.SharePreset != "webhook" || got.ShareTTL != "2h" {
		t.Fatalf("renewal config %+v", got)
	}
	if cfg.ShareAuth != "" || cfg.ShareHeaders != nil {
		t.Fatal("renewalConfig changed the agent's own config")
	}
}
