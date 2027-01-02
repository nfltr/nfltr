// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package docsref

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/docgen"
)

// identityLabels name per-agent, per-task or per-client identities: their
// values come from the fleet, not the code, so a series per value grows
// without bound in a long-lived process (a hub mints a worker id per node
// launch). Per-identity detail belongs in list_agents, orch trace and logs.
var identityLabels = map[string]bool{
	"agent": true, "agent_id": true, "worker": true, "worker_id": true, "task": true, "task_id": true,
	"session": true, "session_id": true, "machine": true, "machine_id": true, "node": true, "node_id": true,
	"hub_id": true, "peer": true, "peer_id": true, "client_id": true, "user": true, "user_id": true,
	"account": true, "account_id": true, "owner": true, "pod": true, "target_pod": true,
}

// TestMetricsCarryNoIdentityLabel fails when a metric this module defines
// (the families TestMetricsDocIsCurrent lists) is labelled by an identity.
// The
// relay modules' families are checked in their own repositories.
func TestMetricsCarryNoIdentityLabel(t *testing.T) {
	root := docgen.Root(t)
	ms := collectMetrics(t, parsePackages(t, root, "internal", "pkg", "cmd/nfltr"))
	if len(ms) == 0 {
		t.Fatal("no metrics found")
	}
	for _, m := range ms {
		for l := range strings.SplitSeq(m.labels, ",") {
			if l = strings.Trim(strings.TrimSpace(l), "`"); identityLabels[l] {
				t.Errorf("%s (%s) is labelled %q, an identity: drop it or use a bounded label", m.name, m.pkg, l)
			}
		}
	}
}
