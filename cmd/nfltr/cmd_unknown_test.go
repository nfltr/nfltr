// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestUnknownCommandHint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, want string }{
		{"login", "did you mean `nfltr login`?"},
		{"statu", "did you mean `nfltr status`?"},
		{"xy", ""},
		{"no such thing", ""},
	} {
		got := app.UnknownCommandHint(tc.name)
		if strings.Count(got, "\n") != 0 || !strings.Contains(got, "Run `nfltr help`") {
			t.Errorf("%q: want one line naming nfltr help, got %q", tc.name, got)
		}
		if tc.want == "" && strings.Contains(got, "did you mean") || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%q: got %q, want suggestion %q", tc.name, got, tc.want)
		}
	}
}
