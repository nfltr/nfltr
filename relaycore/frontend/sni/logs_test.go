// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sni

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/frontend"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/core/sharecode"
	"github.com/nfltr/nfltr/relaycore/internal/sharestore"
)

// TestLogsNameAShareByItsID: a share's code opens the share, so no line a
// routed, unknown or unanswerable host name writes, at any level, has it.
func TestLogsNameAShareByItsID(t *testing.T) {
	t.Parallel()
	store := sharestore.NewInMemory(time.Minute)
	defer store.Close()
	code := store.Issue("agent", time.Minute, sharestore.Policy{})
	for name, tc := range map[string]struct {
		grants frontend.GrantVerifier
		host   string
	}{
		"routed":        {grantsOf(store), code + ".e2ee.test.local"},
		"unknown":       {grantsOf(sharestore.NewInMemory(time.Minute)), code + ".e2ee.test.local"},
		"store away":    {failingGrants{}, code + ".e2ee.test.local"},
		"another host":  {grantsOf(store), code + ".other.test.local"},
		"no share here": {nil, strings.ToUpper(code) + ".e2ee.test.local"},
	} {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // no agent: a route ends at once
		a, b := net.Pipe()
		routeE2EE(ctx, newResolver("e2ee.test.local", tc.grants), session.NewTCPDispatcher(logger, nil, directory.NewNoOpInventory()), logger, a, tc.host, nil)
		_ = b.Close()
		if strings.Contains(strings.ToLower(logs.String()), strings.ToLower(code)) {
			t.Errorf("%s: the code is logged:\n%s", name, logs.String())
		}
		if !strings.Contains(logs.String(), sharecode.ID(code)) {
			t.Errorf("%s: the share's id is not logged:\n%s", name, logs.String())
		}
	}
}
