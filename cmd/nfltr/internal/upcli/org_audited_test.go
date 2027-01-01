// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import (
	"path/filepath"
	"testing"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
)

// TestServedOrgIsAudited: every Org nfltr
// up and nfltr serve give a service (clockedOrg, clockedFresh; the
// the demo smoke's skewed clock too) keeps the session's record, so the agent
// refuses a session whose open record is not written.
func TestServedOrgIsAudited(t *testing.T) {
	for _, clock := range []string{"", filepath.Join(t.TempDir(), "clock")} {
		t.Setenv("NFLTR_DEMO_CLOCK_FILE", clock)
		for _, o := range []agent.Org{clockedOrg((*orgmachine.Machine)(nil)), clockedFresh((*orgmachine.Fresh)(nil))} {
			if _, ok := o.(agent.OrgAuditor); !ok {
				t.Errorf("clock %q: %T serves organisation sessions unrecorded", clock, o)
			}
			if _, ok := o.(agent.OrgForeigner); !ok {
				t.Errorf("clock %q: %T does not say who is of another organisation", clock, o)
			}
		}
	}
}
