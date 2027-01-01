// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"slices"
	"testing"
)

func TestParseInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	j := fs.Bool("json", false, "")
	d := fs.Duration("time", 0, "")
	pos, err := ParseInterspersed(fs, []string{"--json", "home/db", "--time", "2s", "extra"})
	if err != nil || !*j || d.String() != "2s" || !slices.Equal(pos, []string{"home/db", "extra"}) {
		t.Fatalf("got %v %v %v %v", pos, err, *j, *d)
	}
}
