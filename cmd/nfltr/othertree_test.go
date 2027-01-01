// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import "strings"

// otherTree: a package of the stack's other trees (the former relay,
// relay-core, send and pipe modules, closed/), not the client's own.
func otherTree(p string) bool {
	for _, t := range []string{"relay/", "relaycore/", "send/", "pipe/", "closed/"} {
		if strings.HasPrefix(p, "github.com/nfltr/nfltr/"+t) {
			return true
		}
	}
	return false
}
