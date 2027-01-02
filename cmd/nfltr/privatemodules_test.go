// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// privateModules are modules that are not public. nfltr builds and tests from
// public modules only (its relays are the released nfltr-relay:
// internal/platform/nfltrtestbin), so none of them may appear in go.mod,
// vendor/modules.txt or an import. The paths are split so a search for
// them finds imports only.
var privateModules = []string{
	"github.com/nfltr/relay-" + "server",
	"github.com/nfltr/" + "hosted",
	"github.com/nfltr/" + "orch",
}

// private is the private module path names (itself or a package of it), or "".
func private(path string) string {
	for _, m := range privateModules {
		if path == m || strings.HasPrefix(path, m+"/") {
			return m
		}
	}
	return ""
}

func TestNoPrivateModules(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, f := range []string{"go.mod", filepath.Join("vendor", "modules.txt")} {
		b, err := os.ReadFile(filepath.Join(root, f)) // #nosec G304 -- the module's own files
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for n := 1; sc.Scan(); n++ {
			for _, w := range strings.Fields(sc.Text()) {
				if m := private(strings.SplitN(w, "@", 2)[0]); m != "" {
					t.Errorf("%s:%d names private module %s: %s", f, n, m, sc.Text())
				}
			}
		}
	}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "node_modules", ".git", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if m := private(p); m != "" {
				t.Errorf("%s imports %s (private module %s)", path, p, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
