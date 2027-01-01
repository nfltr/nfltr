// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"slices"
	"testing"
)

func TestReorderArgs(t *testing.T) {
	cases := []struct {
		name  string
		in    []string
		want  []string // fs.Args() after parsing the reordered args
		nm    string   // --name's value
		share bool
	}{
		{"positional then flags", []string{"8080", "--share", "--name", "x"}, []string{"8080"}, "x", true},
		{"flags only", []string{"--share", "--name", "myapp"}, []string{}, "myapp", true},
		{"positional only", []string{"8080"}, []string{"8080"}, "", false},
		{"empty", []string{}, []string{}, "", false},
		{"flag with equals", []string{"8080", "--name=myapp", "--share"}, []string{"8080"}, "myapp", true},
		// A bool flag takes no value: the positional after it stays one,
		// in order, and the flags after it are still parsed.
		{"bool flag before positionals", []string{"8080", "--share", "extra"}, []string{"8080", "extra"}, "", true},
		{"bool flag before positional then flag", []string{"--share", "8080", "--name", "x"}, []string{"8080"}, "x", true},
		{"stdin dash is positional", []string{"-", "--name", "x"}, []string{"-"}, "x", false},
		// A flag that takes a value takes "-" (stdin) as it, as flag.Parse
		// does: nfltr login --code-file -.
		{"dash as a flag's value", []string{"--name", "-", "--share"}, []string{}, "-", true},
		{"dash value then positional", []string{"--name", "-", "8080"}, []string{"8080"}, "-", false},
		{"after -- every argument is positional", []string{"a", "--name", "x", "--", "-b", "--share"}, []string{"a", "-b", "--share"}, "x", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("x", flag.ContinueOnError)
			share := fs.Bool("share", false, "")
			name := fs.String("name", "", "")
			if err := fs.Parse(ReorderArgs(fs, tc.in)); err != nil {
				t.Fatal(err)
			}
			if got := fs.Args(); !slices.Equal(got, tc.want) || *name != tc.nm || *share != tc.share {
				t.Fatalf("ReorderArgs(%v): args %q name %q share %v, want %q %q %v", tc.in, got, *name, *share, tc.want, tc.nm, tc.share)
			}
		})
	}
}
