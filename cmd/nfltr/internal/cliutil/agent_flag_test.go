// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"testing"
)

// TestAgentFlagIsAgent: every command names its agent with --agent (cat
// serve's name); --name is gone, with no alias.
func TestAgentFlagIsAgent(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	var v string
	AgentNameVar(fs, &v, "d", "agent identity")
	if fs.Lookup("name") != nil {
		t.Fatal("--name is registered: the agent flag is --agent only")
	}
	if err := fs.Parse([]string{"--agent", "web"}); err != nil || v != "web" {
		t.Fatalf("--agent web: v=%q err=%v", v, err)
	}
}
