// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentenv

import (
	"slices"
	"testing"
)

func TestForChildStripsSessionAndModelKeys(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"CLAUDE_EFFORT=high",
		"HOME=/home/op",
		"CLAUDECODE=1",
		"CLAUDE_CODE_HARBOR_KITE=1", // operator shell value: never inherited
		"CLAUDE_CODE_TMPDIR=/op/tmp",
		"CLAUDE_CODE_OAUTH_TOKEN=tok",
		"ANTHROPIC_MODEL=x",
		"ANTHROPIC_API_KEY=ak",
		"ANTHROPIC_BASE_URL=https://api.example",
		"OPENAI_API_KEY=ok",
		"CURSOR_API_KEY=ck",
		"HTTPS_PROXY=http://proxy:3128",
		"no_proxy=localhost",
		"NFLTR_COORDINATOR_MODEL=keep",
		"NFLTR_DECOMPOSE_TIMEOUT=keep",
		"NFLTR_CLAUDE_MODEL=drop",
		"CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS=1", // operator's agent-teams switch: never inherited
		"CLAUDE_EFFORT=low",                      // later duplicate of a stripped key: also removed
		"DUP=1",
		"DUP=2", // later duplicate of a kept key: both kept, order preserved
		"MALFORMED",
	}
	want := []string{
		"PATH=/usr/bin",
		"HOME=/home/op",
		"CLAUDE_CODE_OAUTH_TOKEN=tok",
		"ANTHROPIC_API_KEY=ak",
		"ANTHROPIC_BASE_URL=https://api.example",
		"OPENAI_API_KEY=ok",
		"CURSOR_API_KEY=ck",
		"HTTPS_PROXY=http://proxy:3128",
		"no_proxy=localhost",
		"NFLTR_COORDINATOR_MODEL=keep",
		"NFLTR_DECOMPOSE_TIMEOUT=keep",
		"DUP=1",
		"DUP=2",
		"MALFORMED",
		"CLAUDE_CODE_HARBOR_KITE=0",
	}
	if got := ForChild(in); !slices.Equal(got, want) {
		t.Fatalf("ForChild =\n%q\nwant\n%q", got, want)
	}
}

func TestForChildStripsEveryListedKey(t *testing.T) {
	in := make([]string, 0, len(StrippedKeys))
	for _, k := range StrippedKeys {
		in = append(in, k+"=v")
	}
	if got := ForChild(in); !slices.Equal(got, []string{"CLAUDE_CODE_HARBOR_KITE=0"}) {
		t.Fatalf("ForChild left %q", got)
	}
}

func TestForChildStripsRelayCredentials(t *testing.T) {
	in := []string{"PATH=/usr/bin", "NFLTR_MACHINE_KEY=k", "ANTHROPIC_API_KEY=ak", "NFLTR_SERVER=relay:443"}
	want := []string{"PATH=/usr/bin", "ANTHROPIC_API_KEY=ak", "NFLTR_SERVER=relay:443", "CLAUDE_CODE_HARBOR_KITE=0"}
	if got := ForChild(in); !slices.Equal(got, want) {
		t.Fatalf("ForChild =\n%q\nwant\n%q", got, want)
	}
}

func TestForChildRelayAccessOptInKeepsCredentials(t *testing.T) {
	in := []string{"NFLTR_MACHINE_KEY=k", RelayAccessKey + "=1"}
	if got := ForChild(in); !slices.Equal(got, append(slices.Clone(in), "CLAUDE_CODE_HARBOR_KITE=0")) {
		t.Fatalf("opt-in ForChild = %q", got)
	}
}
