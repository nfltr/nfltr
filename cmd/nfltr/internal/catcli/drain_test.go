// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/upcli"
)

// TestServeDrainsAsUpDoes (network-faults loss-1pct and
// loss-5pct: cat-pipe 4 and 17 failed ops, nfltr-pipe 0): a one-shot
// serve's stop lets its session's tail reach the relay, as nfltr up's and
// nfltr-pipe listen's do (upcli.DefaultDrain, nfnet's listenDrain). With
// no drain the stop cut the agent's gRPC stream with the tail and the end
// still queued for it, and the relay ended the session "tcp session lost:
// the agent's stream ended".
func TestServeDrainsAsUpDoes(t *testing.T) {
	t.Parallel()
	if got := serveRunOptions(&serveFlags{}).Drain; got != upcli.DefaultDrain {
		t.Fatalf("serve's drain %v, want nfltr up's %v", got, upcli.DefaultDrain)
	}
}
