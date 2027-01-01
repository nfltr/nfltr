// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTLAIsEverySpec: a module in a deeper directory would be missing from
// TLA (the pattern is one level deep).
func TestTLAIsEverySpec(t *testing.T) {
	var want []string
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".tla") {
			want = append(want, filepath.ToSlash(p))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := fs.Glob(TLA, "*/*.tla")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) || len(got) == 0 {
		t.Fatalf("spec.TLA = %q, want every module %q", got, want)
	}
}
