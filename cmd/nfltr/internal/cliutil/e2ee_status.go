// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

// E2EEStatus is what every CLI surface says about who can read a path: end
// to end only when TLS (or Noise) ends on the agent and the
// client checks the agent's key; otherwise the relay can read it. Nothing
// in between.
func E2EEStatus(endToEnd bool) string {
	if endToEnd {
		return "end to end: the relay can't read this"
	}
	return "the relay can read this"
}
