// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"bytes"
	"flag"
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

func TestSecretEnvStringNeverPrintsTheSecret(t *testing.T) {
	t.Setenv("NFLTR_TEST_PASSWORD", "sk-live-secret")
	fset := flag.NewFlagSet("x", flag.ContinueOnError)
	var out bytes.Buffer
	fset.SetOutput(&out)
	var key string
	SecretEnvStringVar(fset, &key, "password", "NFLTR_TEST_PASSWORD", "password")
	fset.PrintDefaults()
	if key != "sk-live-secret" {
		t.Fatalf("value = %q, want the env value", key)
	}
	if strings.Contains(out.String(), "sk-live") || !strings.Contains(out.String(), "$NFLTR_TEST_PASSWORD") {
		t.Fatalf("help = %q, want $NFLTR_TEST_PASSWORD and no secret", out.String())
	}
}

// secretEnvName matches environment variables holding secrets.
var secretEnvName = regexp.MustCompile(`^[A-Z0-9_]*(API_KEY|PASSWORD|PRIVATE_KEY|TOKEN|SECRET)$`)

// No flag registration in cmd/nfltr may take its default from a secret
// environment variable: flag help and `nfltr docs` print defaults. Use
// SecretEnvStringVar.
func TestNoFlagDefaultsFromSecretEnv(t *testing.T) {
	fset := token.NewFileSet()
	var bad []string
	err := filepath.WalkDir(filepath.Join("..", ".."), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || (sel.Sel.Name != "String" && sel.Sel.Name != "StringVar") {
				return true
			}
			for _, arg := range call.Args {
				ast.Inspect(arg, func(m ast.Node) bool {
					if inner, ok := m.(*ast.CallExpr); ok && len(inner.Args) > 0 {
						if lit, ok := inner.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if name, _ := strconv.Unquote(lit.Value); secretEnvName.MatchString(name) {
								bad = append(bad, fset.Position(call.Pos()).String()+" "+name)
							}
						}
					}
					return true
				})
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("flag defaults read secret env vars (help would print them); use cliutil.SecretEnvStringVar:\n%s", strings.Join(bad, "\n"))
	}
}
