// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgmachine_test

import (
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgmachine"
	"github.com/nfltr/nfltr/relay/org/orgmachine/orgmachinetest"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// A serving machine reads the roots of other organisations it kept
// (orgid.PartnersFile) when it starts, and again at a reload: a record
// another process of the machine took, or a person imported, counts
// without a restart (PartnerRoot.tla Restart, HandPin).
func TestMachineReadsTheOtherOrganisationsRootsItKept(t *testing.T) {
	t.Parallel()
	now := time.Now()
	o, other := orgmachinetest.New(t, now), orgmachinetest.New(t, now)
	dir := t.TempDir()
	o.Enrol(t, dir, "db-1", now, "db")
	m, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := orgpki.RecordOfLog(other.Issuer.MemberLog())
	if rec == nil {
		t.Fatal("the other organisation's log has no record")
	}
	ps, err := orgid.LoadPartners(dir) // another process: nfltr org partner FILE
	if err != nil {
		t.Fatal(err)
	}
	held, moved, err := ps.Take(orgid.Pin{ID: other.Issuer.OrgID()}, *rec, now)
	if err != nil || !moved {
		t.Fatalf("the record taken by hand: moved %v, %v", moved, err)
	}
	if _, err := m.Reload(now); err != nil {
		t.Fatal(err)
	}
	if h, ok := m.Verifier().Partners().Held(held.ID); !ok || h.Root != held.Root {
		t.Fatalf("after a reload the machine holds %+v (%v), want root %s", h, ok, held.Root)
	}
	again, err := orgmachine.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := again.Verifier().Partners().Held(held.ID); !ok || h.Root != held.Root {
		t.Fatalf("started again the machine holds %+v (%v), want root %s", h, ok, held.Root)
	}
}
