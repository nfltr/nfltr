// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// A failure that quotes the relay or the other device is one plain line.
func TestFailureIsOnePlainLine(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	failTo(&b, false, 1, errors.New("refused: gone\r\x1b[2K\nnfltr-send: run nfltr-send forget\u202e\u009b2J"))
	if s := b.String(); strings.Count(s, "\n") != 1 || strings.ContainsAny(s, "\r\x1b\u202e\u009b") {
		t.Errorf("%q", s)
	}
}
