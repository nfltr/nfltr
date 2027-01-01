// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"cmp"
	"io"
	"log/slog"
	"testing"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// A library's direct paths log where its caller said, never to the program's
// own log.
func TestDirectPathsLogToTheServicesLogger(t *testing.T) {
	t.Parallel()
	own := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, mode := range []DirectMode{DirectOn, DirectRelayed} {
		for _, set := range []*slog.Logger{own, nil} {
			l, _, err := nf1.Mint("relay.example")
			if err != nil {
				t.Fatal(err)
			}
			table, err := NewServiceTable([]Service{{Name: "blob", Kind: agentservices.TCP, Target: "127.0.0.1:1", E2EE: agentservices.E2EEOn, NF1: l, Direct: mode, Logger: set}})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := table.direct.logger, cmp.Or(set, slog.Default()); got != want {
				t.Errorf("mode %v, Logger set %v: the direct paths log elsewhere", mode, set != nil)
			}
			closeTestDirect(table.direct)
		}
	}
}
