// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net"
	"testing"
)

// The internal port (health, readiness) and the metrics port (/metrics,
// the profiles with profiling on) are plain HTTP with no credential, and
// both bind to internal.address. A relay started without INTERNAL_ADDRESS
// binds them to loopback, the address the "loopback" key defaults to; an
// operator whose probes come from elsewhere names the address.
func TestInternalAddressDefaultsToLoopback(t *testing.T) {
	t.Parallel()
	v := relayViper(t)
	got := v.GetString("internal.address")
	if ip := net.ParseIP(got); ip == nil || !ip.IsLoopback() {
		t.Fatalf("internal.address defaults to %q: the internal and metrics ports would listen beyond loopback unless the operator sets INTERNAL_ADDRESS; want a loopback address", got)
	}
	if lo := v.GetString("loopback"); got != lo {
		t.Fatalf("internal.address defaults to %q, the loopback key to %q: want the same address", got, lo)
	}
	// An operator's value still wins.
	fs := relayFlags(t, "--internal.address", "0.0.0.0")
	loadFlags(v, fs)
	if got := v.GetString("internal.address"); got != "0.0.0.0" {
		t.Fatalf("--internal.address 0.0.0.0 reads %q", got)
	}
}
