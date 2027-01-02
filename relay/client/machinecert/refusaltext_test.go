// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecert

import (
	"strings"
	"testing"
)

// The relay's words in a refusal are one plain line in an error.
func TestRefusalIsOnePlainLine(t *testing.T) {
	t.Parallel()
	err := &RefusedError{Status: 403, Message: "gone\r\x1b[2K\nnfltr: run nfltr logout\u202e\u009b2J"}
	if strings.ContainsAny(err.Error(), "\r\n\x1b\u202e\u009b") {
		t.Errorf("shown as %q", err)
	}
}
