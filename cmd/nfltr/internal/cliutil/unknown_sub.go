// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"io"
)

// UnknownSubcommand writes, on one line, that got is not a subcommand of
// `nfltr <cmd>`, the nearest of subs when one is within two edits, and
// where the list is: a mistyped subcommand printed the command's whole
// help (TestMistypedSubcommandSuggestsOne in cmd/nfltr).
func UnknownSubcommand(w io.Writer, cmd, got string, subs []string) {
	msg := fmt.Sprintf("nfltr %s: unknown command %q", cmd, got)
	best, bestD := "", 3
	for _, s := range subs {
		if d := EditDistance(got, s); d < bestD && d <= max(len(got)/2, 1) {
			best, bestD = s, d
		}
	}
	if best != "" {
		msg += fmt.Sprintf("; did you mean `nfltr %s %s`?", cmd, best)
	} else {
		msg += "."
	}
	_, _ = fmt.Fprintf(w, "%s Run 'nfltr %s --help' for its commands.\n", msg, cmd)
}

// EditDistance is the optimal-string-alignment distance between a and b:
// insertions, deletions, substitutions and adjacent transpositions (orhc is
// one edit from orch).
func EditDistance(a, b string) int {
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(a)][len(b)]
}
