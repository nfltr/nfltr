// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package servicename

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relaycore/core/identity"
)

func TestOfIsAValidService(t *testing.T) {
	long := "build-" + strings.Repeat("x", 60) + ".example.com"
	for _, tc := range []struct{ in, want string }{
		{"devbox", "devbox"},
		{"nfltr-mcp-Apple.local-58335", "nfltr-mcp-apple-local-58335"},
		{"-node-.m1-", "node--m1"},
		{"Bjørns-MacBook", "bj-rns-macbook"},
		{"日本", ""},
		{long, ""}, // checked below: cut with a hash
	} {
		got := Of(tc.in)
		if tc.want != "" && got != tc.want {
			t.Errorf("Of(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if got != "" && !identity.ValidService(got) {
			t.Errorf("Of(%q) = %q: not a valid service", tc.in, got)
		}
	}
	a, b := Of(long+"-1"), Of(long+"-2")
	if a == b || len(a) != identity.MaxServiceLen || !strings.HasPrefix(a, "build-xxx") {
		t.Errorf("long names cut to %q and %q: want two distinct %d-character names keeping their start", a, b, identity.MaxServiceLen)
	}
}
