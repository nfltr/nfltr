// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// TestEveryCommandHasALifetime: every command in the registry is
// classified by what it holds while it runs (nfltrtestbin.Lifetime), so a
// new long-running command is a row of conformance TestLifetimeMatrix, or
// says why not, before it ships.
func TestEveryCommandHasALifetime(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range registry {
		seen[d.Name] = true
		if nfltrtestbin.Lifetime[d.Name] == 0 {
			t.Errorf("nfltr %s is not classified in nfltrtestbin.Lifetime: what does it hold while it runs, and which lifetime test covers it?", d.Name)
		}
	}
	for name := range nfltrtestbin.Lifetime {
		if !seen[name] {
			t.Errorf("nfltrtestbin.Lifetime classifies %q, which the registry has not", name)
		}
	}
}
