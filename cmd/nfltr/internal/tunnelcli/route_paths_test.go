// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"testing"
)

// --allow-path: only listed prefixes pass, and a path that could resolve
// outside a prefix at the backend is refused.
func TestAllowPath(t *testing.T) {
	allow := []string{"/github", "/hooks/ci/"}
	for req, want := range map[string]bool{
		"github": true, "github/": true, "github/tasks?x=1": true, "hooks/ci": true, "hooks/ci/run": true,
		"": false, "githubx": false, "admin": false, "hooks": false,
		"github/../admin": false, "github/%2e%2e/admin": false, "github%2F..%2Fadmin": false,
		"github/..;/admin": false, "github/;x/admin": false, "github/%3b/x": false, "github/%2E%2E;/admin": false,
		"github/%252e%252e/admin": false, "github/%252Fadmin": false, "github/a%2eb": false, `github/%5c..%5cadmin`: false,
		"github/a.b": true, "github/a%20b": true, "github/x?next=%2F;%25": true,
		"github//x": false, `github\..\admin`: false, "github/./x": false,
	} {
		if pathAllowed(allow, req) != want {
			t.Errorf("pathAllowed(%q) = %v, want %v", req, !want, want)
		}
	}
	if !pathAllowed(nil, "anything/../at/all") {
		t.Error("no --allow-path must forward every path")
	}
	cfg := &Config{E2EE: true}
	if err := checkAllowPaths([]string{"/github"}, cfg, map[string]bool{}); err != nil || cfg.E2EE {
		t.Fatalf("default e2ee not turned off: %v e2ee=%v", err, cfg.E2EE)
	}
	for name, c := range map[string]struct {
		paths    []string
		cfg      Config
		explicit map[string]bool
	}{
		"relative":      {[]string{"github"}, Config{}, nil},
		"explicit e2ee": {[]string{"/github"}, Config{E2EE: true}, map[string]bool{"e2ee": true}},
		"mode verified": {[]string{"/github"}, Config{E2EE: true}, map[string]bool{"mode": true}},
		"acme domain":   {[]string{"/github"}, Config{ACMEDomain: "x.example"}, nil},
	} {
		if err := checkAllowPaths(c.paths, &c.cfg, c.explicit); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
