// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nodeagentenv_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
	"github.com/nfltr/nfltr/internal/platform/nodeagentenv"
)

// TestMain keeps this package's tests off any relay (agentcliguard).
// allow:wrapper
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }

// NFLTR_NODE_* is the node operator's configuration (`nfltr node join`
// flag defaults); a node exports none of it to its agents, so a node an
// agent starts never reads its parent's (a release check read the build
// node's approval key). NodeOnly are a subset of Names, and Without drops
// Names and the node's own configuration and keeps the rest.
func TestNodeAgentEnvIsNotNodeConfig(t *testing.T) {
	for _, k := range nodeagentenv.Names {
		if strings.HasPrefix(k, nodeagentenv.NodeConfigPrefix) {
			t.Errorf("%s is in the node operator's namespace: a nested node would read it as its configuration", k)
		}
	}
	for _, k := range nodeagentenv.NodeOnly {
		if !slices.Contains(nodeagentenv.Names, k) {
			t.Errorf("NodeOnly %s is not in Names", k)
		}
	}
	env := []string{"PATH=/bin", nodeagentenv.ToolPolicy + "=p", nodeagentenv.ApprovalPublicKey + "=k",
		"NFLTR_NODE_APPROVAL_PUBLIC_KEY=own", nodeagentenv.MachineDescription + "=d"}
	if got := nodeagentenv.Without(env); !slices.Equal(got, []string{"PATH=/bin"}) {
		t.Fatalf("Without = %q", got)
	}
}
