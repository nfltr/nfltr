// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/agent"
)

// --mode passthrough cannot check share credentials (nobody reads the
// requests): every share policy flag is refused, the IP allowlist too, since
// the relay adds the review preset's generated Basic Auth to an IP-only
// share (nfltr-relay's share issuer: inferPreset, applyPreset).
func TestApplyTLSPassthroughSharePolicy(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]Config{
		"share auth":     {ShareAuth: "bob:pw"},
		"share bearer":   {ShareBearer: "tok"},
		"share header":   {ShareHeaders: []string{"X-Key=v"}},
		"review preset":  {SharePreset: "review"},
		"webhook preset": {SharePreset: "Webhook"},
		"ip allowlist":   {ShareIPAllowlist: "203.0.113.0/24"},
	} {
		if _, err := applyTLSPassthrough(&cfg, "https://localhost:8443", false, nil); err == nil || !strings.Contains(err.Error(), "share") {
			t.Errorf("%s: err %v, want a share policy error", name, err)
		}
	}
	cfg := Config{SharePreset: "public"}
	if _, err := applyTLSPassthrough(&cfg, "https://localhost:8443", false, nil); err != nil {
		t.Fatalf("public share: %v", err)
	}
}

// The share policy the relay returned goes to the agent's E2EE sessions
// when it holds credentials; an IP-only policy is the relay's alone.
func TestRequireIssuedSharePolicy(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		share   ShareIssueResult
		enforce bool
		fails   bool
	}{
		"no share":       {ShareIssueResult{}, false, false},
		"public":         {ShareIssueResult{Code: "swift-bay"}, false, false},
		"ip only":        {ShareIssueResult{Code: "swift-bay", Policy: &shareIssuePolicy{AllowedIPs: []string{"203.0.113.0/24"}}}, false, false},
		"basic auth":     {ShareIssueResult{Code: "swift-bay", Policy: &shareIssuePolicy{BasicAuth: "bob:pw"}}, true, false},
		"bearer":         {ShareIssueResult{Code: "swift-bay", Policy: &shareIssuePolicy{BearerToken: "t"}}, true, false},
		"header":         {ShareIssueResult{Code: "swift-bay", Policy: &shareIssuePolicy{RequiredHeaders: map[string]string{"X-Key": "v"}}}, true, false},
		"invalid header": {ShareIssueResult{Code: "swift-bay", Policy: &shareIssuePolicy{RequiredHeaders: map[string]string{"X Key": "v"}}}, false, true},
	} {
		e2ee, err := agent.NewE2EESetup("agent-1", "", "", slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		enforced, err := requireIssuedSharePolicy(e2ee, tc.share)
		if enforced != tc.enforce || (err != nil) != tc.fails {
			t.Errorf("%s: enforced %v, err %v", name, enforced, err)
		}
	}
}
