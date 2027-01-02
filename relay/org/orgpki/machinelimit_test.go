// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"errors"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/client/orglog"
)

// limit has the root sign the policy number num with a limit of n machines.
func (o *logOrg) limit(t *testing.T, num int64, n int) {
	t.Helper()
	sp, err := SignPolicy(o.root, orgid.Policy{OrgID: o.iss.OrgID(), Number: num, Machines: n})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.iss.TakePolicy(sp, t0); err != nil {
		t.Fatal(err)
	}
}

// spec/rootheld/MachineLimit.tla: a member adds machines up to the
// policy's number (NeverAddedPast), a refused code enrols once there is room
// (RefusedCodeStays), a lower number ends no machine (OnlyRemovalRemoves),
// one that renews no more takes no place (RoomIsTaken), and an admin and the
// owner have no limit (AdminsUnlimited).
func TestMachineLimit(t *testing.T) {
	t.Parallel()
	const ana = "ana@example.com"
	o := newLogOrg(t)
	o.must(t, o.root, orglog.OpPersonAdd, orglog.PersonAdd{Email: ana})
	add := func(person, name string) error {
		_, _, err := o.redeem(t, o.code(t, person, "web"), name)
		return err
	}
	full := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrRefused) || !errors.Is(err, ErrMachineLimit) || !strings.Contains(err.Error(), "nfltr machines revoke") {
			t.Fatalf("%v, want refused at the limit with the next step", err)
		}
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ok(add(ana, "a-1")) // no policy: no limit
	o.limit(t, 1, 2)
	ok(add(ana, "a-2"))
	code := o.code(t, ana, "web")
	n := len(o.iss.MemberLog())
	_, _, err := o.redeem(t, code, "a-3")
	full(err)
	if got := len(o.iss.MemberLog()); got != n {
		t.Fatalf("the refused machine's entry is in the log: %d entries, want %d", got, n)
	}
	ok(add(o.owner, "o-1"))
	ok(add(o.owner, "o-2"))
	ok(add(o.owner, "o-3"))
	o.iss.roster.init()
	o.iss.roster.people[ana] = &personRec{role: RoleAdmin}
	ok(add(ana, "a-4"))
	o.iss.roster.people[ana].role = RoleMember

	o.limit(t, 2, 1)
	st := o.iss.MemberLogState()
	live := 0
	for key, m := range st.Machines {
		if _, in := st.Admits(key); in && m.Person == ana {
			live++
		}
	}
	if live != 3 || o.iss.names["a-1"].revoked {
		t.Fatalf("ana has %d machines after the number went under what they have, want 3", live)
	}
	o.limit(t, 3, 3)
	full(add(ana, "a-5"))
	for key, m := range st.Machines {
		if m.Machine == "a-1" {
			o.must(t, o.root, orglog.OpMachineRemove, orglog.MachineRemove{Key: key})
		}
	}
	_, _, err = o.redeem(t, code, "a-3")
	ok(err)

	full(add(ana, "a-6"))
	c := o.iss.certs[o.iss.names["a-2"].serials[0]]
	c.notAfter = t0.Add(-RenewGrace)
	ok(add(ana, "a-6"))

	s, err := o.iss.SignedStatus(t0)
	ok(err)
	if !strings.Contains(string(s.Body), `"machine_limit":3`) {
		t.Fatal("the status does not say the limit the issuer holds to")
	}
	o.limit(t, 4, 0)
	ok(add(ana, "a-7"))
}
