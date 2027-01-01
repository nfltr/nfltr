// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package fleetapi

import (
	"net/http"
	"strings"
	"testing"
)

// The relay's words in a refusal are one plain line in an error.
func TestRefusalIsOnePlainLine(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict} {
		if err := Refusal(status, "gone\r\x1b[2K\nnfltr: run nfltr logout\u202e\u009b2J", false); strings.ContainsAny(err.Error(), "\r\n\x1b\u202e\u009b") {
			t.Errorf("%d is shown as %q", status, err)
		}
	}
}
