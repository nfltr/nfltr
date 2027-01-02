// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDropProgramArg(t *testing.T) {
	dir := t.TempDir()
	prog := filepath.Join(dir, "nfltr")
	other := filepath.Join(dir, "other")
	for _, p := range []string{prog, other} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"linker leaves the program", []string{"/system/bin/linker64", prog, "version"}, []string{"/system/bin/linker64", "version"}},
		{"program path repeated", []string{prog, prog, "version"}, []string{prog, "version"}},
		{"plain command", []string{prog, "version"}, []string{prog, "version"}},
		{"another file is an argument", []string{prog, other}, []string{prog, other}},
		{"relative path is an argument", []string{"/system/bin/linker64", "nfltr"}, []string{"/system/bin/linker64", "nfltr"}},
		{"directory is an argument", []string{"/system/bin/linker64", dir}, []string{"/system/bin/linker64", dir}},
	} {
		if got := dropProgramArg(slices.Clone(tc.args), filepath.Join(dir, "missing")); !slices.Equal(got, tc.want) {
			t.Errorf("%s: dropProgramArg(%q) = %q, want %q", tc.name, tc.args, got, tc.want)
		}
	}
}
