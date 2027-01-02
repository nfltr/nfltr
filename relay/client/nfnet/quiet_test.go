// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"log/slog"
	"testing"
)

// Config.Logger nil is no log: a service gets a logger that says nothing, not
// nil, which would be the program's own log.
func TestListenWithNoLoggerIsSilent(t *testing.T) {
	t.Parallel()
	s, err := listenService(Config{Relay: "relay.test", Agent: "a", Token: "t"}, "chat", ListenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Logger == nil || s.Logger.Enabled(t.Context(), slog.LevelError) {
		t.Error("a Listen with no Logger logs")
	}
}
