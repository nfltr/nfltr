// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"regexp"
	"strings"
	"testing"
)

// The words a person's normal output never names:
// they stay in --json, nfltr org status and the logs.
var internalWords = regexp.MustCompile(`(?i)certificate|\bCRL\b|issuer|serial|generation|\bo-[a-z2-7]{26}\b`)

// filePaths matches an absolute or home path in a line: the test's own temp
// dir (on a Mac it carries the run's directory names) is not output text.
var filePaths = regexp.MustCompile(`(?:^|[\s"'(=])(?:~|/)[^\s"')]*`)

// plainWordsHits returns each line of out that names an internal word
// outside a file path, with the word.
func plainWordsHits(out string) [][2]string {
	var hits [][2]string
	for l := range strings.SplitSeq(out, "\n") {
		if w := internalWords.FindString(filePaths.ReplaceAllString(l, " ")); w != "" {
			hits = append(hits, [2]string{w, l})
		}
	}
	return hits
}

func checkPlainWords(t *testing.T, cmd, out string) {
	t.Helper()
	for _, h := range plainWordsHits(out) {
		t.Errorf("%s prints %q: %s", cmd, h[0], h[1])
	}
}

// A path under a directory named like an internal word is not a finding;
// the word in the text still is.
func TestPlainWordsIgnorePaths(t *testing.T) {
	for _, out := range []string{
		"Recovery key saved: /Users/x/tmp/TestInit/001/nfltr-recovery.key",
		`next: nfltr join "~/serial/code"`,
		"key file (/private/var/folders/certificate/k)",
	} {
		if h := plainWordsHits(out); len(h) != 0 {
			t.Errorf("%q: hits %v, want none", out, h)
		}
	}
	for _, out := range []string{
		"the issuer is ready: /tmp/x",
		"certificate saved",
		"group/serial 3",
	} {
		if h := plainWordsHits(out); len(h) != 1 {
			t.Errorf("%q: hits %v, want one", out, h)
		}
	}
}
