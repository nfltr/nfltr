// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package conformance is the connect sidecar's language-neutral contract
// suite: it
// drives the real nfltr and nfltr-relay binaries only through their
// contract — bytes, half closes, JSON-line events, exit codes, endpoint
// permissions, /status, flow control, parent death and gRPC through a
// mapping — against a private local relay with TLS (self-signed, pinned)
// and agents run by `nfltr up` in front of in-process services. $0: no
// model, no network beyond loopback. Run: make test-connect-conformance.
package conformance

import (
	"os"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/agentcliguard"
)

// TestMain keeps the suite off every real relay and agent CLI the host
// points at. allow:wrapper
func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }
