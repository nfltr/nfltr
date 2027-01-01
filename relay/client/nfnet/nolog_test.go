// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/orgid"
)

// TestOrgDialWithNoMemberLogNamesTheFix: machines that hold no member
// log admit no one; the dialler's error (its own check refuses the
// server: the code is unchanged) names the fix, a join again.
func TestOrgDialWithNoMemberLogNamesTheFix(t *testing.T) {
	t.Parallel()
	o := newTestOrg(t)
	o.machine(t, "web", "web")
	o.machine(t, "cli", "db")
	var ids []*orgid.Identity
	for _, d := range o.dirs {
		for _, f := range []string{orgid.LogFile, orgid.CheckpointFile} {
			ok(os.Remove(filepath.Join(d, f)))
		}
		ids = append(ids, must(orgid.Load(d)))
	}
	o.allowDB(ids[0], "web")
	raw, done := orgServer(t, ids[0], agent.MachineALPN("web", "pg"))
	err := echo(orgClient(raw, webPG, ids[1], done))
	if err == nil || !strings.Contains(err.Error(), "nfltr join") {
		t.Fatalf("dial with no member log: %v; want nfltr join named", err)
	}
}
