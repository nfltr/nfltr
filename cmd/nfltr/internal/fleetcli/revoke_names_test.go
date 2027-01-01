// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli/orgclitest"
	"github.com/nfltr/nfltr/relay/org/orgissuer"
)

func stubNames(t *testing.T, names func(string) (orgcli.TwoNames, bool, error)) *[]string {
	t.Helper()
	stubPublish(t, nil)
	stubAwait(t, nil)
	revoked := &[]string{}
	t.Cleanup(func() {
		revokeMachine, revokeName, namesOf, confirmAt = orgcli.RevokeMachine, orgcli.RevokeName, orgcli.NamesOf, orgcli.Confirm
	})
	namesOf = names
	confirmAt = func(string) (bool, error) { return false, errors.New("no terminal") }
	revokeMachine = func(id, name string, _ time.Time) (string, bool, error) { // remoteRemove: the log has no box1
		*revoked = append(*revoked, id+"/"+name)
		return "", true, nil
	}
	revokeName = func(name string, _ time.Time) (bool, error) { *revoked = append(*revoked, name); return true, nil }
	return revoked
}

const box1ID = "m-bbbbbbbbbbbbbbbbbbbbbbbbbb"

// box1 is nfltr-1 in the organisation, and the lookup that says so fails:
// its organisation half stays, so the revoke must not end as done.
func TestRevokeWithoutTheSecondNameIsNotDone(t *testing.T) {
	//serial: the lookup of the names is a package variable
	run := revokeRelay(t, box1ID)
	stubNames(t, func(string) (orgcli.TwoNames, bool, error) { return orgcli.TwoNames{}, false, errors.New("HTTP 502") })
	if out, code := run("revoke", "box1"); code == 0 || !strings.Contains(out, "organisation certificate: NOT revoked") {
		t.Errorf("exit 0 with the organisation's half never found:\n%s", out)
	}
}

// A name that fits two machines revokes neither, and each is listed with its
// id and the command that revokes it alone.
func TestRevokeOfANameOfTwoMachinesRevokesNeither(t *testing.T) {
	//serial: the lookup of the names is a package variable
	const otherID = "m-dddddddddddddddddddddddddd"
	for name, c := range map[string]struct {
		names orgcli.TwoNames
		two   bool
		err   error
		want  []string
	}{
		"one the relay's, one the organisation's": {
			err:  orgcli.SeveralMachines{Name: "box1", Each: []orgcli.OneOf{{ID: box1ID, Relay: "box1", Org: "nfltr-1"}, {ID: otherID, Relay: "ana-laptop", Org: "box1"}}},
			want: []string{box1ID + ": box1 at the relay, nfltr-1 in the organisation: nfltr machines revoke " + box1ID, otherID + ": ana-laptop at the relay, box1 in the organisation: nfltr machines revoke " + otherID}},
		"the relay's is no person's": { // the relay's list alone has it
			names: orgcli.TwoNames{ID: otherID, Relay: "ana-laptop", Org: "box1", Person: "ana@example.com", ByOrg: true}, two: true,
			want: []string{box1ID + ": box1 at the relay: nfltr machines revoke " + box1ID, otherID + ": ana-laptop at the relay, box1 in the organisation: nfltr machines revoke " + otherID}},
		"the organisation's has no id": {
			err:  orgcli.SeveralMachines{Name: "box1", Each: []orgcli.OneOf{{ID: box1ID, Relay: "box1", Org: "nfltr-1"}, {Org: "box1"}}},
			want: []string{"nfltr machines revoke " + box1ID, "no id at the relay: box1 in the organisation: give the other one another name first (nfltr machines rename " + box1ID + " NEW-NAME), then nfltr machines revoke box1"}},
	} {
		t.Run(name, func(t *testing.T) {
			run := revokeRelay(t, box1ID)
			revoked := stubNames(t, func(string) (orgcli.TwoNames, bool, error) { return c.names, c.two, c.err })
			out, code := run("revoke", "box1")
			if code == 0 || strings.Contains(out, "relay credential: revoked") || len(*revoked) != 0 {
				t.Errorf("exit %d, revoked %q:\n%s", code, *revoked, out)
			}
			for _, w := range append(c.want, "box1 fits 2 machines", "nothing was revoked") {
				if !strings.Contains(out, w) {
					t.Errorf("no %q in:\n%s", w, out)
				}
			}
		})
	}
}

// The organisation's box1 is the relay's ana-laptop, and the relay's box1, a
// machine of no person, is revoked by its id: the organisation's stays.
func TestRevokeByIDLeavesTheOrganisationsOther(t *testing.T) {
	//serial: the lookup of the names is a package variable
	run := revokeRelay(t, box1ID)
	revoked := stubNames(t, func(arg string) (orgcli.TwoNames, bool, error) {
		return orgcli.TwoNames{ID: "m-other", Relay: "ana-laptop", Org: "box1", ByOrg: true}, arg == "box1", nil
	})
	t.Cleanup(func() { machineScopes = orgcli.MachineScopes })
	machineScopes = func() map[string]orgcli.MachineScope { return map[string]orgcli.MachineScope{"box1": {}} }
	if out, code := run("revoke", box1ID); code == 0 || !strings.Contains(out, "run nfltr machines revoke "+box1ID+" at a terminal") {
		t.Errorf("exit %d without a yes:\n%s", code, out)
	}
	confirmAt = func(string) (bool, error) { return true, nil }
	out, code := run("revoke", box1ID)
	if code != 0 || !strings.Contains(out, "relay credential: revoked") || len(*revoked) != 0 || !strings.Contains(out, "box1 in the organisation is another machine, and is not revoked") {
		t.Errorf("exit %d, revoked %q in the organisation too:\n%s", code, *revoked, out)
	}
}

// By the id of a machine whose name in the organisation fits another one, with
// no terminal: the refusal names the id again, not the name that is refused.
func TestRevokeByIDAsksForTheID(t *testing.T) {
	//serial: the lookup of the names is a package variable
	run := revokeRelay(t, box1ID)
	revoked := stubNames(t, func(string) (orgcli.TwoNames, bool, error) {
		return orgcli.TwoNames{ID: box1ID, Relay: "ana-laptop", Org: "box1"}, true, nil
	})
	if out, code := run("revoke", box1ID); code == 0 || len(*revoked) != 0 || !strings.Contains(out, "run nfltr machines revoke "+box1ID+" at a terminal") {
		t.Errorf("exit %d, revoked %q:\n%s", code, *revoked, out)
	}
}

// Two machines of one name in the relay's own list: neither is revoked or renamed.
func TestOneNameTwiceInTheList(t *testing.T) {
	t.Parallel()
	f := fleet{Machines: []machine{{ID: "m-1", Name: "box1"}, {ID: "m-2", Name: "box1"}, {ID: "m-2", Name: "box1"}}}
	if _, err := f.machine("box1"); err == nil || !strings.Contains(err.Error(), "nfltr machines revoke m-1") || strings.Count(err.Error(), "revoke m-2") != 1 {
		t.Errorf("box1: %v", err)
	}
	if m, err := f.machine("m-2"); err != nil || m.ID != "m-2" {
		t.Errorf("m-2: %v %v", m, err)
	}
}

// On an issuer's machine that is no member, the relay lists box2's machine id
// as box1: the name revokes neither, and each id revokes its own, one the
// relay does not list too.
func TestRevokeOnTheIssuerOfANameOfTwoMachines(t *testing.T) {
	//serial: the put of the status is a package variable
	const listedNowhere = "m-eeeeeeeeeeeeeeeeeeeeeeeeee"
	for arg, in := range map[string][2]bool{"box1": {true, true}, box1ID: {true, false}, listedNowhere: {false, true}} {
		t.Run(arg, func(t *testing.T) {
			run := revokeRelay(t, box1ID)
			stubPublish(t, nil)
			dir := filepath.Join(filepath.Dir(os.Getenv("NFLTR_CONFIG")), "org")
			orgclitest.WriteOrg(t, dir, "ops")
			enrolName(t, dir, "box1", listedNowhere)
			enrolName(t, dir, "box2", box1ID)
			out, code := run("revoke", arg)
			s, err := orgissuer.Lock(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Unlock()
			iss, err := s.Open()
			if err != nil {
				t.Fatal(err)
			}
			if got := [2]bool{iss.Live("box1"), iss.Live("box2")}; got != in || (code != 0) != (arg == "box1") {
				t.Errorf("exit %d, box1 and box2 in: %v, want %v:\n%s", code, got, in, out)
			}
			if arg == "box1" && (strings.Contains(out, "relay credential: revoked") || !strings.Contains(out, "nfltr machines revoke "+box1ID) || !strings.Contains(out, "nfltr machines revoke "+listedNowhere)) {
				t.Errorf("not both ids, or the relay's half revoked:\n%s", out)
			}
		})
	}
}
