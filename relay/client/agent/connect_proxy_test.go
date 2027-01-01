// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"os"
	"os/exec"
	"testing"
)

// TestAgentLinkOverAProxyIsNoQUIC: where the environment names a proxy for the
// relay, the agent link does not go around it over UDP. The environment is
// read once in a process, so each case is one of its own.
func TestAgentLinkOverAProxyIsNoQUIC(t *testing.T) {
	t.Parallel()
	const child = "NFLTR_TEST_PROXY_CHILD"
	if want := os.Getenv(child); want != "" {
		a := &agent{cfg: Config{ServerAddr: "relay.example:443", TLS: true}}
		if got := a.quicDialer() != nil; got != (want == "quic") {
			t.Fatalf("QUIC to the relay: %v", got)
		}
		return
	}
	for name, env := range map[string][]string{
		"quic":     {child + "=quic"},
		"proxy":    {child + "=none", "HTTPS_PROXY=http://proxy.example:3128"},
		"no proxy": {child + "=quic", "HTTPS_PROXY=http://proxy.example:3128", "NO_PROXY=relay.example"},
	} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAgentLinkOverAProxyIsNoQUIC$") // #nosec G204 G702 -- this test's own binary
		cmd.Env = append([]string{"HOME=" + t.TempDir()}, env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}
