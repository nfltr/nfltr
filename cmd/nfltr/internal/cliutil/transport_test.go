// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"strings"
	"testing"
)

// TestTransport: --transport takes tcp, quic, auto ("" is tcp), and names
// itself when it refuses a value.
func TestTransport(t *testing.T) {
	for in, want := range map[string]string{"": "tcp", "tcp": "tcp", "quic": "quic", "auto": "auto"} {
		if got, err := Transport(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := Transport("udp"); err == nil || !strings.Contains(err.Error(), "--transport") {
		t.Errorf("udp: %v", err)
	}
}
