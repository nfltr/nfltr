// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package servicescli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/svcname"
	"github.com/nfltr/nfltr/relay/client/orgid"
	presencev1 "github.com/nfltr/nfltr/relay/proto/nfltr/presence/v1"
)

// A service of another organisation's machine that this machine holds a
// grant for is listed by the name a client dials, with that organisation's
// id: the relay lists nothing of another account. A name this account has
// too is a second row, the organisation telling them apart (--org dials
// it), and an ended grant is listed no more.
func TestServicesListAGrantedServiceOfAnotherOrganisation(t *testing.T) {
	const cust = "o-aaaaaaaaaaaaaaaaaaaaaaaaaa"
	now := time.Now()
	held := []orgid.CrossHeld{
		{Org: cust, Where: "db-1", Service: "pg", Until: now.Add(time.Hour)},
		{Org: cust, Where: "desk", Service: "ssh", Until: now.Add(time.Hour)}, // this account has a desk/ssh of its own
	}
	agents := []*presencev1.Agent{{AgentId: "m-1.ssh", Labels: map[string]string{svcname.MachineLabel: "desk"}, Services: []*presencev1.Service{{Name: "ssh", Kind: "tcp"}}}}
	o := options{granted: func(at time.Time) []orgid.CrossHeld {
		if at.After(now.Add(time.Minute)) { // the grants ended
			return nil
		}
		return held
	}}
	rows := o.rows(agents)
	if len(rows) != 3 || rows[0].Name != "desk/ssh" || rows[0].Org != "" || rows[1].Name != "db-1/pg" || rows[1].Org != cust || rows[1].Up() != 1 || rows[1].Instances[0].AgentID != cust ||
		rows[2].Name != "desk/ssh" || rows[2].Org != cust {
		t.Fatalf("rows %+v, want this account's desk/ssh, and the customer's db-1/pg and desk/ssh", rows)
	}
	var js, table bytes.Buffer
	for _, c := range diff(nil, rows) {
		writeChange(&js, c, true)
	}
	if !strings.Contains(js.String(), `"event":"added","name":"db-1/pg","instance":"`+cust+`","down":false,"org":"`+cust+`"`) {
		t.Errorf("the watch's first listing: %s, want db-1/pg added", js.String())
	}
	writeTable(&table, rows, false)
	if !strings.Contains(table.String(), "db-1/pg") || !strings.Contains(table.String(), cust) {
		t.Errorf("the table: %s", table.String())
	}
	if got := Granted(held, "db-1/pg"); len(got) != 1 || got[0].Name != "db-1/pg" {
		t.Errorf("filtered to db-1/pg: %+v", got)
	}
	o.granted = func(time.Time) []orgid.CrossHeld { return nil }
	if got := diff(rows, o.rows(agents)); len(got) != 2 || got[0].Event != "removed" || got[0].Name != "db-1/pg" || got[1].Event != "removed" || got[1].Name != "desk/ssh" || got[1].Org != cust {
		t.Errorf("after the grants' end: %+v, want the customer's db-1/pg and desk/ssh removed", got)
	}
	if got := (options{}).rows(agents); len(got) != 1 {
		t.Errorf("a machine that asked no customer: %+v", got)
	}
}
