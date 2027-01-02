// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func zshCompletionOutput(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	app.GenerateZshCompletion(&b)
	return b.String()
}

func bashCompletionCommands(t *testing.T) []string {
	t.Helper()
	var b bytes.Buffer
	app.GenerateBashCompletion(&b)
	out := b.String()
	re := regexp.MustCompile(`commands="([^"]+)"`)
	m := re.FindStringSubmatch(out)
	if len(m) < 2 {
		t.Fatal("bash completion missing commands= line")
	}
	return strings.Fields(m[1])
}

func zshTopLevelCommands(t *testing.T, out string) []string {
	t.Helper()
	// The top-level array is nfltr_commands, up to the first per-command array.
	_, out, _ = strings.Cut(out, "nfltr_commands=(")
	if idx := strings.Index(out, "    local -a "); idx > 0 {
		out = out[:idx]
	}
	re := regexp.MustCompile(`'([a-z0-9][-a-z0-9]*):`)
	var names []string
	for _, m := range re.FindAllStringSubmatch(out, -1) {
		if len(m) >= 2 {
			names = append(names, m[1])
		}
	}
	return names
}

func TestZshCompletionUsesDescribe(t *testing.T) {
	t.Parallel()
	out := zshCompletionOutput(t)
	if !strings.Contains(out, "_describe") {
		t.Fatalf("zsh completion must use _describe; got: %q", out)
	}
	if count := strings.Count(out, "_describe"); count < 2 {
		t.Fatalf("zsh completion should have multiple _describe calls, got %d", count)
	}
	// zsh's special `commands` hash rejects an odd-length list, so the
	// script broke whenever the top-level command count was odd.
	if strings.Contains(out, "\n    commands=(") {
		t.Fatal("zsh completion assigns zsh's special `commands` parameter")
	}
}

func TestZshCompletionPerCommandDescriptions(t *testing.T) {
	t.Parallel()
	out := zshCompletionOutput(t)
	top := app.CompletionTopLevel()
	for _, cmd := range top {
		want := "'" + cmd.Name + ":"
		if !strings.Contains(out, want) {
			t.Fatalf("zsh completion missing description entry for top-level %q", cmd.Name)
		}
	}
}

func TestZshAndBashStayInSync(t *testing.T) {
	t.Parallel()
	out := zshCompletionOutput(t)
	bashNames := bashCompletionCommands(t)
	zshNames := zshTopLevelCommands(t, out)
	bashSet := make(map[string]struct{}, len(bashNames))
	for _, n := range bashNames {
		bashSet[n] = struct{}{}
	}
	zshSet := make(map[string]struct{}, len(zshNames))
	for _, n := range zshNames {
		zshSet[n] = struct{}{}
	}
	for _, n := range bashNames {
		if _, ok := zshSet[n]; !ok {
			t.Fatalf("bash command %q missing from zsh top-level completions", n)
		}
	}
	for _, n := range zshNames {
		if _, ok := bashSet[n]; !ok {
			t.Fatalf("zsh command %q missing from bash commands list", n)
		}
	}
}
