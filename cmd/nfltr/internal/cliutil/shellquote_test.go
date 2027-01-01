// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import "testing"

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{"/a b/nfltr": `'/a b/nfltr'`, "it's": `'it'\''s'`, "home/db": "home/db", "": "''"} {
		if got := ShellQuote(in); got != want {
			t.Errorf("ShellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
