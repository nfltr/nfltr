// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli/machinetest"
)

// tcp: perf is the agent's own perf sink, under agent: only, with no
// forward; at start its target becomes a sink on a session queue.
func TestLoadPerfSink(t *testing.T) {
	machinetest.Enrolled(t, "relay.test")
	for _, c := range []struct{ body, want string }{
		{"services:\n  perf: { tcp: perf }\n", "under agent:"},
		{"agent: lab\nservices:\n  perf: { tcp: perf, forward: \"127.0.0.1:9\" }\n", "give no forward"},
	} {
		if _, err := Load(writeConfig(t, 0o600, c.body), Common{Server: "relay.test:443"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %v, want %q", c.body, err, c.want)
		}
	}
	f, err := Load(writeConfig(t, 0o600, "agent: lab\nservices:\n  perf: { tcp: perf }\n  db: { tcp: 5432 }\n"), Common{Server: "relay.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	if !f.Services[0].Perf || f.Services[1].Perf {
		t.Fatalf("Perf flags %v %v", f.Services[0].Perf, f.Services[1].Perf)
	}
	ctx := t.Context()
	specs := f.Identity.Services
	startPerfSinks(ctx, f.Services, specs)
	// The sink is served on a session queue (no loopback port); the
	// connect conformance perf tests run sessions through it.
	if specs[1].Target != "localhost:5432" || specs[1].Queue != nil || specs[0].Target != "" || specs[0].Queue == nil {
		t.Fatalf("specs %+v %+v, want db by port and perf on a queue", specs[0], specs[1])
	}
}
