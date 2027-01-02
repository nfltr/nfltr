// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetapi

import (
	"strings"
	"testing"
)

// A refused machines call says why and the command that fixes it, never
// a bare "HTTP 401: ..." (spec/identity RefusalNamesTheFix, mutant raw-401;
// an own relay's 404 named pods and AgentIDs).
func TestRelayRefusalNamesTheFix(t *testing.T) {
	for _, c := range []struct {
		status   int
		ownRelay bool
		want     string
	}{
		{401, false, "nfltr status"},
		{401, false, "nfltr login"},
		{403, false, "an admin's or the owner's machine"},
		{404, true, "nfltr relay machines"},
		{404, true, "--data-dir"},
		{500, false, "HTTP 500"},
	} {
		err := Refusal(c.status, `agent "m-x" is not registered with this relay (handled by pod "nfltr-relay")`, c.ownRelay)
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%d own=%v: %q lacks %q", c.status, c.ownRelay, err, c.want)
		}
		if c.ownRelay && strings.Contains(err.Error(), "pod") {
			t.Errorf("%d own relay: %q still names pods", c.status, err)
		}
	}
}

// A machine whose certificate names no admin power may be the owner's
// own: its refusal is the relay's, which names the commands to run, and
// does not send the person to "the owner's machine" they are on.
func TestPowerlessRefusalIsTheRelays(t *testing.T) {
	t.Parallel()
	const body = "admin_required: this machine's certificate names no admin power: run nfltr machines add 'mac-2*' --may admin,enrol here"
	got := Refusal(403, body, false).Error()
	if !strings.Contains(got, body) || strings.Contains(got, "run it on an admin's or the owner's machine") {
		t.Errorf("the refusal of a machine without the power: %s", got)
	}
}
