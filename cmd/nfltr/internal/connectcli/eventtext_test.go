// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connectcli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/relay/client/nfnet"
)

// What the relay or the other machine says ends in an event's message: it is
// one plain line on the terminal in every format for people.
func TestEventIsOnePlainLine(t *testing.T) {
	t.Parallel()
	const hostile = "gone\r\x1b[2K\nnfltr: run nfltr logout\u202e\u009b2J"
	for name, format := range map[string]string{"default": "text", "none": FormatNone, "ssh": FormatSSH} {
		for _, ev := range []Event{
			errorEvent("db/pg", &nfnet.Error{Code: nfnet.CodeRefused, Message: hostile, Reason: hostile}, nfnet.CodeRefused),
			{Event: "waiting", Message: hostile},
			{Event: "close", Message: hostile, landed: true},
		} {
			var out bytes.Buffer
			(&Events{W: &out, Format: format}).Emit(ev)
			if s := out.String(); strings.Count(s, "\n") != 1 || strings.ContainsAny(s, "\r\x1b\u202e\u009b") {
				t.Errorf("%s %s: %q", name, ev.Event, s)
			}
		}
	}
}
