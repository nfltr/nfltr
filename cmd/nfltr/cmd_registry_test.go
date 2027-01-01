// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestValidateRegistry_Default(t *testing.T) {
	if err := validateRegistry(registry); err != nil {
		t.Fatalf("validateRegistry(registry) error = %v", err)
	}
}

func TestValidateRegistry_DuplicateCommand(t *testing.T) {
	t.Parallel()

	dup := []cmdDef{
		{Name: "x", Desc: "one", Category: catOther, Audience: audiencePublic},
		{Name: "x", Desc: "two", Category: catOther, Audience: audiencePublic},
		{Name: "help", Desc: "h", Category: catOther, Audience: audiencePublic},
		{Name: "version", Desc: "v", Category: catOther, Audience: audiencePublic},
	}

	err := validateRegistry(dup)
	if err == nil {
		t.Fatal("validateRegistry(dup) = nil, want error")
	}
	if !strings.Contains(err.Error(), "duplicate command") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// Every command must say who it is for: the public reference, help and
// completion all derive from the audience.
func TestValidateRegistry_RequiresAudience(t *testing.T) {
	t.Parallel()

	cmds := []cmdDef{
		{Name: "x", Desc: "one", Category: catOther},
		{Name: "help", Desc: "h", Category: catOther, Audience: audiencePublic},
		{Name: "version", Desc: "v", Category: catOther, Audience: audiencePublic},
	}
	if err := validateRegistry(cmds); err == nil || !strings.Contains(err.Error(), "invalid audience") {
		t.Fatalf("validateRegistry without audience = %v, want invalid audience", err)
	}
}

// The root help's Quick Start is the Getting Started path (login, then
// share a local service), not a retired on-ramp.
func TestGenerateTopLevelUsage_QuickStartIsGettingStarted(t *testing.T) {
	t.Parallel()

	var b bytes.Buffer
	app.TopLevelUsage(&b)
	_, quick, ok := strings.Cut(b.String(), "Quick Start")
	if !ok {
		t.Fatal("top-level help has no Quick Start")
	}
	quick, _, _ = strings.Cut(quick, "Environment:")
	for _, want := range []string{"nfltr login", "nfltr http 8080", "00-getting-started"} {
		if !strings.Contains(quick, want) {
			t.Errorf("Quick Start lacks %q:\n%s", want, quick)
		}
	}
	if strings.Contains(quick, "quickstart") {
		t.Errorf("Quick Start sends new users to nfltr quickstart:\n%s", quick)
	}
}

func TestGenerateTopLevelUsage_NoPricingNoDeletedCommands(t *testing.T) {
	t.Parallel()

	var b bytes.Buffer
	app.TopLevelUsage(&b)
	out := b.String()

	if strings.Contains(out, "pricing") {
		t.Fatalf("top-level help should not mention pricing anymore: %q", out)
	}
	if strings.Contains(out, "Legacy mode") || strings.Contains(out, "nfltr --api-key") {
		t.Fatalf("top-level help should be subcommand-only: %q", out)
	}
	for _, removed := range []string{"\n  copilot       ", "\n  claude        ", "\n  codex         "} {
		if strings.Contains(out, removed) {
			t.Fatalf("top-level help should not list removed AI wrapper command %q: %q", removed, out)
		}
	}
	// Deleted by the CLI cut: no alias, no stub.
	for _, removed := range []string{"command", "terminal", "ai", "clipboard", "notify", "demo", "db"} {
		if strings.Contains(out, "\n  "+removed+" ") {
			t.Fatalf("top-level help lists deleted command %q: %q", removed, out)
		}
		if _, ok := commandHandlers[removed]; ok {
			t.Fatalf("deleted command %q still dispatches", removed)
		}
	}
	if strings.Contains(out, "p2p call") || strings.Contains(out, "chat, call") {
		t.Fatalf("top-level help names the deleted p2p call: %q", out)
	}
	if strings.Contains(out, "orch") {
		t.Fatalf("top-level help names orch, which left nfltr (the orch plugin, a separate repository): %q", out)
	}
}

func TestGenerateBashCompletion_StreamVerbs(t *testing.T) {
	t.Parallel()

	var b bytes.Buffer
	app.GenerateBashCompletion(&b)
	out := b.String()

	if !strings.Contains(out, ` pipe forward ssh cp perf serve `) || strings.Contains(out, `cat)`) {
		t.Fatalf("bash completion missing the top-level stream verbs: %q", out)
	}
	for _, removed := range []string{" copilot ", " claude ", " codex "} {
		if strings.Contains(out, removed) {
			t.Fatalf("bash completion should not list removed AI wrapper command %q: %q", removed, out)
		}
	}
}
