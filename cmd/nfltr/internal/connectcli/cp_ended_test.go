// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"errors"
	"io"
	"strings"
	"testing"
)

// A cp whose sessions all ended without a cut one says so without a Go
// format error (it read "...answer: %!w(<nil>)"); a cut one's error
// stays wrapped.
func TestSessionsEndedNeverWrapsNil(t *testing.T) {
	t.Parallel()
	if msg := sessionsEnded(nil).Error(); strings.Contains(msg, "%!") {
		t.Fatalf("nil last: %q", msg)
	}
	if err := sessionsEnded(io.ErrUnexpectedEOF); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("cut last not wrapped: %v", err)
	}
}
