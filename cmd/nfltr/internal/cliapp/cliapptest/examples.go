// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapptest

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
)

// EveryCommandHasExamples fails for a command of a whose --help has no
// examples, unless allow names it (MCP backends the worker runtime starts,
// plumbing, meta commands whose examples live under a sibling).
func EveryCommandHasExamples(t *testing.T, a *cliapp.App, allow map[string]bool) {
	t.Helper()
	for _, cmd := range a.Registry {
		t.Run(cmd.Name, func(t *testing.T) {
			if allow[cmd.Name] {
				t.Skipf("command %q is allowlisted — no examples required", cmd.Name)
			}
			var buf bytes.Buffer
			if !a.CommandUsage(&buf, cmd.Name) {
				t.Fatalf("command %q not found in the registry", cmd.Name)
			}
			help := buf.String()
			if !strings.Contains(strings.ToLower(help), "example") && !strings.Contains(help, "$ nfltr") {
				t.Errorf("command %q --help text has no examples section.\nAdd a HelpDoc function with at least one Examples entry.\n\nCurrent output:\n%s", cmd.Name, help)
			}
		})
	}
}
