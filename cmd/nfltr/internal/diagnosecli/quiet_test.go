// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package diagnosecli

import (
	"strings"
	"testing"
)

func TestDiagnose_QuietHelperSuppressesProgress(t *testing.T) {
	step := "DNS resolution (example.com)"

	if got := formatDiagnoseProgress(step, true, true); got != "" {
		t.Fatalf("quiet successful step returned %q, want empty string", got)
	}

	got := formatDiagnoseProgress(step, false, true)
	if got == "" {
		t.Fatal("quiet failed step returned empty string, want failure summary")
	}
	if !strings.Contains(got, step) {
		t.Fatalf("quiet failed step summary %q does not include step %q", got, step)
	}
}

func TestDiagnose_QuietHelperVerboseFallback(t *testing.T) {
	if got := formatDiagnoseProgress("TLS handshake", true, false); got == "" {
		t.Fatal("verbose successful step returned empty string, want progress line")
	}
}

func TestDiagnose_QuietHelperFailureLineIncludesStep(t *testing.T) {
	step := "gRPC channel (nfltr.xyz:443)"

	got := formatDiagnoseProgress(step, false, true)
	if !strings.Contains(got, step) {
		t.Fatalf("quiet failure summary %q does not include step %q", got, step)
	}
}
