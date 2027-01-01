// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapp

import (
	"bytes"
	"strings"
	"testing"
)

// The nfltr mark (internal/platform/brand/nfltr.svg) heads the top-level
// help: the arch in the default foreground, the post in the accent #2457F5.
const plainMark = "" +
	"      ╭─────╮\n" +
	"     ╭╯     ╰╮\n" +
	"     │   ╷   │\n" +
	"     │   │   │\n" +
	"     ╵   │   ╵\n" +
	"         ╵\n"

func TestHelpMarkPlain(t *testing.T) {
	if got := helpMark(false); got != plainMark {
		t.Fatalf("helpMark(false) =\n%s\nwant\n%s", got, plainMark)
	}
}

func TestHelpMarkColorsOnlyThePost(t *testing.T) {
	const a, r = "\x1b[38;2;36;87;245m", "\x1b[0m"
	want := "" +
		"      ╭─────╮\n" +
		"     ╭╯     ╰╮\n" +
		"     │   " + a + "╷" + r + "   │\n" +
		"     │   " + a + "│" + r + "   │\n" +
		"     ╵   " + a + "│" + r + "   ╵\n" +
		"         " + a + "╵" + r + "\n"
	if got := helpMark(true); got != want {
		t.Fatalf("helpMark(true) = %q\nwant %q", got, want)
	}
}

func TestTopLevelUsageStartsWithTheMark(t *testing.T) {
	var b bytes.Buffer
	(&App{Title: "nfltr title", Bin: "nfltr"}).TopLevelUsage(&b)
	// go test's output is not a terminal, so cliutil turns colour off.
	if !strings.HasPrefix(b.String(), plainMark+"\nnfltr title\n") {
		t.Fatalf("top-level help does not start with the plain mark and title:\n%s", b.String())
	}
}
