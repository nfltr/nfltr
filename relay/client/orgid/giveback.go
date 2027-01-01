// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"encoding/json"
	"path/filepath"

	"github.com/nfltr/nfltr/relay/client/orgaudit"
)

// DropDirectGrant forgets the direct grants of organisation org for
// request id in GrantsFile: this machine gave its access back, and no
// session presents them any more. It returns once the file no longer
// holds them, durably.
func (m *Identity) DropDirectGrant(org, id string) error {
	return orgaudit.DropLines(filepath.Join(m.dir, GrantsFile), func(line []byte) bool {
		var s SignedAct
		var a GrantAct
		return json.Unmarshal(line, &s) == nil && json.Unmarshal(s.Body, &a) == nil && a.OrgID == org && a.ID == id
	})
}
