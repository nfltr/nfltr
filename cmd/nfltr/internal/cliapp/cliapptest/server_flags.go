// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapptest

import (
	"slices"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliconfig"
	"github.com/nfltr/nfltr/internal/platform/proxyurl"
)

// ServerFlagsDefaultToHostedRelay walks every command of tree (public and
// operator) and fails when a --server or --proxy-url default is not the
// shared one, or when fewer than min such flags were seen. `wg socks5` once
// defaulted to one relay address while `wg serve` used another, so the
// private-LAN guide hung (R2-G3). resolvedAtRunTime names commands whose
// relay flags default to empty and are resolved at run time by
// cliconfig.ResolveRelay (which falls back to DefaultServer).
func ServerFlagsDefaultToHostedRelay(t *testing.T, tree cliapp.DocTree, resolvedAtRunTime []string, min int) {
	t.Helper()
	want := map[string][]string{
		"server": {"$NFLTR_SERVER, else " + cliconfig.DefaultServer},
		// --proxy-url is derived from --server when left at its default.
		"proxy-url": {"$NFLTR_PROXY_URL", "$NFLTR_PROXY_URL, else " + proxyurl.LocalHTTPProxyDefault},
	}
	seen := 0
	for _, c := range tree.Commands {
		for _, f := range c.Flags {
			allowed, ok := want[f.Name]
			if !ok {
				continue
			}
			seen++
			if f.Default == "" && slices.Contains(resolvedAtRunTime, c.Name()) {
				continue
			}
			if !slices.Contains(allowed, f.Default) {
				t.Errorf("%s --%s defaults to %q; want one of %q (register it with cliutil.ServerFlag)", c.Name(), f.Name, f.Default, allowed)
			}
		}
	}
	if seen < min {
		t.Fatalf("checked only %d relay flags; the walk no longer sees the commands' flags", seen)
	}
}
