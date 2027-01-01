// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"strings"
	"testing"
)

// nfltr people remove ends the machine of a person whose join the roster
// missed: their invite is open there still, and the machine is in. Before, it
// said the invite was removed and left the machine.
func TestRemovalOfAPersonTheRosterMisses(t *testing.T) {
	t.Parallel()
	const bob = "bob@example.com"
	h, relay := grantSetup(t)
	idpRule(t, h, bob)
	if code, _, errs := h.people("invite", bob); code != 0 {
		t.Fatalf("invite: %s", errs)
	}
	h.joinPerson(t, relay, "bob-1", bob)
	code, out, errs := h.people("remove", bob)
	if code != 0 || !strings.Contains(out, "bob-1: organisation certificate revoked") {
		t.Errorf("remove: %d %q %s", code, out, errs)
	}
	if st := h.memberState(t); !st.RemovedPersons[bob] {
		t.Error("the member log still holds the person, and the machine with them")
	}
}
