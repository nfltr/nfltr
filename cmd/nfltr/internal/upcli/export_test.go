// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package upcli

import "io"

// LoadForTest is load, for the external tests (issuer_only_test.go).
var LoadForTest = load

// PairHereForTest is pairHere with whether a terminal is attached.
func PairHereForTest(terminal bool, out, errw io.Writer) int {
	t := pairTerminal
	defer func() { pairTerminal = t }()
	pairTerminal = func() bool { return terminal }
	return pairHere(out, errw)
}

// ErrNotJoined is errNotJoined.
var ErrNotJoined = errNotJoined
