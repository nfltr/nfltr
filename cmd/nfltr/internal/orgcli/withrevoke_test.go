// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"encoding/json"
	"testing"

	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relay/org/orgpki"
)

// nfltr access revoke publishes its own revoke also when this machine did
// not keep it (its member log does not name it an approver yet), and once
// when it did.
func TestARevokeNotKeptIsStillPublished(t *testing.T) {
	t.Parallel()
	revoke := func(id, sig string) []byte {
		body, err := json.Marshal(orgpki.GrantAct{Act: orgpki.GrantRevoke, ID: id})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(orgid.SignedAct{Body: body, Sig: []byte(sig)})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	held := orgid.RevokeMessage{Revokes: []json.RawMessage{revoke("r-1", "a")}}
	if got := withRevoke(held, "r-2", revoke("r-2", "a")).Revokes; len(got) != 2 {
		t.Fatalf("%d revokes published, want the one held and r-2", len(got))
	}
	if got := withRevoke(held, "r-1", revoke("r-1", "b")).Revokes; len(got) != 1 {
		t.Fatalf("r-1 is published %d times", len(got))
	}
}
