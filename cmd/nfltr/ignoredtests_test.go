// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"go/build/constraint"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ignoredTestsAllowed are the _test.go files that may carry a build
// constraint naming the tag "ignore", each with its reason. Empty: a test
// behind //go:build ignore compiles nowhere and runs nowhere, so nothing
// checks its claim (ten tests moved out of nfltr sat so, unchecked).
var ignoredTestsAllowed = map[string]string{}

// TestNoIgnoredTestFiles: no _test.go file of this module is built only
// under the tag "ignore".
func TestNoIgnoredTestFiles(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "node_modules", "testdata", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if ignoredBuild(t, path) {
			if _, ok := ignoredTestsAllowed[filepath.ToSlash(rel)]; !ok {
				t.Errorf("%s: //go:build ignore: the test runs nowhere; make it run or delete it (or list it in ignoredTestsAllowed with a reason)", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// ignoredBuild reports whether file's build constraint names the tag ignore.
func ignoredBuild(t *testing.T, file string) bool {
	f, err := os.Open(file) // #nosec G304 -- the module's own files
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "package ") {
			return false
		}
		if !constraint.IsGoBuild(line) {
			continue
		}
		expr, err := constraint.Parse(line)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		named := false
		expr.Eval(func(tag string) bool { named = named || tag == "ignore"; return false })
		return named
	}
	return false
}
