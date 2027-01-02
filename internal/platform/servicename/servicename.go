// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package servicename turns a name nfltr derives (from a hostname, a
// machine id, a pid) into a relay service name: what an agent registers as
// on the relay, [a-z0-9-], not starting or ending with '-', at most
// identity.MaxServiceLen characters (relay-core identity.ValidService).
package servicename

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// hashLen is the hex digits of the suffix a cut name ends with, so two long
// names with one prefix stay apart.
const hashLen = 6

// Of is s as a service name: lowercased, every other character '-', trimmed
// of '-'; a name over identity.MaxServiceLen keeps its start and ends with
// '-' and a short hash of s. "" when nothing of s is left.
func Of(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if len(name) <= identity.MaxServiceLen {
		return name
	}
	sum := sha256.Sum256([]byte(s))
	head := strings.TrimRight(name[:identity.MaxServiceLen-1-hashLen], "-")
	return head + "-" + hex.EncodeToString(sum[:])[:hashLen]
}
