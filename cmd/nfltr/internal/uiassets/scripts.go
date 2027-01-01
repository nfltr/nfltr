// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package uiassets

import _ "embed"

// approve.js is generated from src/approve.ts by the site's build
// (`make web-build`); the client embeds it here so it links nothing of web/.
//
//go:embed approve.js
var approveJS string

// ApproveJS returns the approvals page's script (nfltr up approvals:).
func ApproveJS() string { return approveJS }
