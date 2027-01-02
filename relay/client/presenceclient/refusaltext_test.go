// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package presenceclient

import (
	"strings"
	"testing"
)

// The relay's words in a refusal are one plain line in an error: they move
// no cursor and add no line of nfltr's.
func TestRefusalIsOnePlainLine(t *testing.T) {
	t.Parallel()
	const raw = "\r\n\x1b\u202e\u009b"
	for _, body := range []string{
		"gone\r\x1b[2K\nnfltr: run nfltr logout\u202e\u009b2J",
		`{"code":7,"message":"gone\r\u001b[2K\nnfltr: run nfltr logout\u202e\u009b2J"}`,
		`{"code":7,"message":"m","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"R\r\u001b[2K\n\u202e"}]}`,
	} {
		if err := typedError(403, []byte(body)); strings.ContainsAny(err.Error(), raw) {
			t.Errorf("%q is shown as %q", body, err)
		}
	}
}
