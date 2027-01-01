// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapptest

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
)

// DispatchMatchesRegistry fails when a's top-level help, completion and
// dispatch drift apart: every dispatched command has a registry entry, every
// visible registry command is in the help and the completion, and hidden
// commands are in neither.
func DispatchMatchesRegistry(t *testing.T, a *cliapp.App) {
	t.Helper()
	var registered []string
	for _, cmd := range a.Registry {
		registered = append(registered, cmd.Name)
		if _, ok := a.Handlers[cmd.Name]; !ok {
			t.Errorf("registry command %q does not dispatch (missing from the handlers)", cmd.Name)
		}
	}
	for name := range a.Handlers {
		if !slices.Contains(registered, name) {
			t.Errorf("dispatched command %q has no registry entry, so help and completion cannot list it", name)
		}
	}

	var help bytes.Buffer
	a.TopLevelUsage(&help)
	completed := map[string]bool{}
	for _, c := range a.CompletionTree() {
		completed[c.Name] = true
	}
	for _, cmd := range a.Registry {
		hidden := cmd.Audience == cliapp.AudienceHidden
		if listed := strings.Contains(help.String(), "\n  "+cmd.Name+" "); listed == hidden {
			t.Errorf("command %q: listed in top-level help = %v, hidden = %v", cmd.Name, listed, hidden)
		}
		if completed[cmd.Name] == hidden {
			t.Errorf("command %q: in completion = %v, hidden = %v", cmd.Name, completed[cmd.Name], hidden)
		}
	}
}
