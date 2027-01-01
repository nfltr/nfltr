// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// retiredForms are the dial names svcname.Parse refuses now
// (<machine>.<agent>/<service>, agents, <service>@<group>) and the
// allow_group audience the signed access rules replaced.
var retiredForms = regexp.MustCompile(`<machine>\.<agent>|\.<agent>|<agent>/<|<machine>\.<service>|<service>@|<name>@<group>|@<group>|@` + "`group`" + `|allowed groups`)

// TestNoRetiredNameForms: no string literal of nfltr's code (help, errors,
// hints) names a retired form (a refusal still told the
// user a machine "is dialled as <machine>.<agent>", which nfltr refuses).
func TestNoRetiredNameForms(t *testing.T) {
	fset := token.NewFileSet()
	checked := 0
	for _, root := range []string{".", "../../internal"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			checked++
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				if s, err := strconv.Unquote(lit.Value); err == nil && retiredForms.MatchString(s) {
					t.Errorf("%s: %q names a retired form (%s); say <where>/<service> (svcname.Form)", fset.Position(lit.Pos()), retiredForms.FindString(s), s)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 200 {
		t.Fatalf("checked only %d files; the walk broke", checked)
	}
}
