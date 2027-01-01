// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
)

// One step points a machine at a self-hosted relay: server, HTTPS URL and
// pin; --reset forgets the relay.
func TestConfigSetRelaySavesAndResets(t *testing.T) {
	configTestSetup(t)
	pin := strings.Repeat("AB:", 31) + "AB"
	_, stderr, rc := captureConfigCmd(t, []string{"login", "--relay", "relay.lan:8443", "--proxy-url", "https://relay.lan:8444/", "--cert-sha256", pin})
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%q", rc, stderr)
	}
	cfg := cliconfig.LoadConfig()
	if cfg.Server != "relay.lan:8443" || cfg.ProxyURL != "https://relay.lan:8444" || cfg.RelayCertSHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("saved %+v", cfg)
	}
	if got := cliconfig.SavedRelayCertPin(); got != strings.Repeat("ab", 32) {
		t.Fatalf("SavedRelayCertPin = %q", got)
	}
	if _, stderr, rc := captureConfigCmd(t, []string{"login", "--relay", "hosted"}); rc != 0 {
		t.Fatalf("reset rc=%d %q", rc, stderr)
	}
	cfg = cliconfig.LoadConfig()
	if cfg.Server != "" || cfg.ProxyURL != "" || cfg.RelayCertSHA256 != "" {
		t.Fatalf("after reset %+v", cfg)
	}
}

func TestConfigSetRelayRejectsBadInput(t *testing.T) {
	for name, args := range map[string][]string{
		"scheme server":   {"login", "--relay", "https://r:8443", "--proxy-url", "https://r:8444"},
		"no proxy url":    {"login", "--relay", "r:8443"},
		"bad proxy url":   {"login", "--relay", "r:8443", "--proxy-url", "r:8444"},
		"no TLS":          {"login", "--relay", "r:8443", "--proxy-url", "http://r:8444"},
		"short pin":       {"login", "--relay", "r:8443", "--proxy-url", "https://r:8444", "--cert-sha256", "abcd"},
		"non-hex pin":     {"login", "--relay", "r:8443", "--proxy-url", "https://r:8444", "--cert-sha256", strings.Repeat("zz", 32)},
		"two servers arg": {"login", "--relay", "r:8443", "s:8443", "--proxy-url", "https://r:8444"},
	} {
		t.Run(name, func(t *testing.T) {
			configTestSetup(t)
			_, stderr, rc := captureConfigCmd(t, args)
			if rc == 0 {
				t.Fatal("accepted")
			}
			// The error and where the help is, not the help.
			if n := strings.Count(strings.TrimSpace(stderr), "\n") + 1; n > 2 || !strings.Contains(stderr, "--help") {
				t.Fatalf("%d lines: %q", n, stderr)
			}
			if cfg := cliconfig.LoadConfig(); cfg.Server != "" {
				t.Fatalf("saved %+v", cfg)
			}
		})
	}
}
