// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"regexp"
	"strings"
	"testing"
)

// TestPathLineNamesADirectPath: the line nfltr send and receive print for a
// path that left the relay starts as the NAT lab and the benchmarks look for
// it (the direct-path labs):
// change them with it. A punched path does not say that
// the relay carries nothing.
func TestPathLineNamesADirectPath(t *testing.T) {
	t.Parallel()
	direct := regexp.MustCompile(`(?m)^(Direct|Likely a direct) connection`)
	for reason, want := range map[string]bool{
		ReasonDirectLAN: true, ReasonDirectInternet: true, ReasonDirectWebRTC: true, ReasonPunched: true,
		ReasonDirectLost: false, ReasonNoRoute: false, ReasonPeerRelayOnly: false, ReasonFinishedEarly: false, ReasonRelayFaster: false,
	} {
		var b strings.Builder
		pathLine(&b)(want, reason)
		if direct.MatchString(b.String()) != want {
			t.Errorf("%s: %q; read as a direct path: %v, want %v", reason, b.String(), !want, want)
		}
		if reason == ReasonPunched && strings.Contains(b.String(), "no longer carries") {
			t.Errorf("a punched path says the relay carries nothing: %q", b.String())
		}
	}
}
