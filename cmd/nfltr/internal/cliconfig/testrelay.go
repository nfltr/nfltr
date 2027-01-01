// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliconfig

import "flag"

// NoTestRelay is the relay a test gets when it names none (a test without
// --relay once reached the production relay). The .invalid
// name never resolves (RFC 6761), so such a test fails at its dial, and the
// name says the fix: name the test's own relay (--server, --relay or
// NFLTR_SERVER).
const NoTestRelay = "a-test-must-name-its-relay.invalid:443"

// DefaultRelay is the relay a command dials when nothing names one: the
// hosted relay, DefaultServer, except in a test (a go test binary, or an
// nfltr built with the test tags, nfltrtestbin), where it is NoTestRelay.
func DefaultRelay() string {
	if testBuild || flag.Lookup("test.v") != nil {
		return NoTestRelay
	}
	return DefaultServer
}
