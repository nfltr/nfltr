// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetcli

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/orgcli"
)

// A machine the relay calls box1 and the organisation nfltr-1: revoke by
// the relay's name shows both names and asks, then ends both; without a
// yes nothing is revoked, and with no terminal the refusal names the
// command that needs no question. The relay's word alone revokes nothing.
func TestMachinesRevokeByTheRelaysName(t *testing.T) {
	//serial: the lookup of the names and the question are package variables
	const id = "m-bbbbbbbbbbbbbbbbbbbbbbbbbb"
	for name, c := range map[string]struct {
		names   orgcli.TwoNames
		two     bool
		lookErr error
		yes     bool
		askErr  error
		code    int
		revoked []string // the organisation names revoked, "id/" before one with its relay machine
		want    string
	}{
		"yes":         {names: orgcli.TwoNames{Relay: "box1", Org: "nfltr-1", Person: "ana@example.com"}, two: true, yes: true, revoked: []string{id + "/nfltr-1"}, want: "revoked nfltr-1 (" + id + "):"},
		"no":          {names: orgcli.TwoNames{Relay: "box1", Org: "nfltr-1", Person: "ana@example.com"}, two: true, code: 1, want: "not confirmed; nothing was revoked"},
		"no terminal": {names: orgcli.TwoNames{Relay: "box1", Org: "nfltr-1", Person: "ana@example.com"}, two: true, askErr: errors.New("no terminal"), code: 1, want: "box1 is the relay's name for nfltr-1, ana@example.com's machine in the organisation: run nfltr machines revoke nfltr-1; nothing was revoked"},
		"one name":    {revoked: []string{id + "/box1"}, want: "revoked box1 (" + id + "):"},
		"unknown":     {lookErr: errors.New("no answer"), revoked: []string{id + "/box1"}, want: "could not check whether box1 has another name in the organisation (no answer); revoking box1"},
	} {
		t.Run(name, func(t *testing.T) {
			run := revokeRelay(t, id)
			stubPublish(t, nil)
			stubAwait(t, nil)
			var revoked, asked []string
			t.Cleanup(func() {
				revokeMachine, revokeName, namesOf, confirmAt = orgcli.RevokeMachine, orgcli.RevokeName, orgcli.NamesOf, orgcli.Confirm
			})
			revokeMachine = func(id, name string, _ time.Time) (string, bool, error) {
				revoked = append(revoked, id+"/"+name)
				return name, true, nil
			}
			revokeName = func(name string, _ time.Time) (bool, error) { revoked = append(revoked, name); return true, nil }
			namesOf = func(arg string) (orgcli.TwoNames, bool, error) {
				if arg != "box1" {
					t.Errorf("asked for the names of %q", arg)
				}
				return c.names, c.two, c.lookErr
			}
			confirmAt = func(q string) (bool, error) { asked = append(asked, q); return c.yes, c.askErr }
			out, code := run("revoke", "box1")
			if code != c.code || !slices.Equal(revoked, c.revoked) || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, revoked %q, want exit %d, %q and %q in:\n%s", code, revoked, c.code, c.revoked, c.want, out)
			}
			if wantAsk := c.two; wantAsk != (len(asked) == 1) || wantAsk && !strings.Contains(asked[0], "box1 is the relay's name for nfltr-1, ana@example.com's machine in the organisation") {
				t.Fatalf("asked %q", asked)
			}
			if code == 1 && strings.Contains(out, "relay credential") {
				t.Fatalf("the relay credential ended without a yes:\n%s", out)
			}
		})
	}
}
