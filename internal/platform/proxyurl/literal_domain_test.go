// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package proxyurl

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestNoLiteralServiceDomain: no shipped Go file names the hosted service's
// domains as a bare host string, which is how a share, agent or site URL
// gets built from a literal instead of what the relay answers (its
// http.share_domain and http.content_domain). Comments, help text and
// full URLs ("https://nfltr.xyz/docs") are not bare hosts.
func TestNoLiteralServiceDomain(t *testing.T) {
	domains := []string{"nfltr.xyz", "nfltr.page"}
	allowed := map[string]string{
		"internal/platform/proxyurl/derive.go:nfltr.xyz": "hostedDomain: the hosted relay's dial address, never a share or agent host",
	}
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	// orch/ (its own module) has its own copy of this test.
	for _, dir := range []string{"cmd/nfltr", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				v = strings.ToLower(v)
				for _, d := range domains {
					if strings.Contains(v, "/") || v != d && !strings.HasSuffix(v, "."+d) { // a URL is not a bare host
						continue
					}
					if _, ok := allowed[rel+":"+v]; ok {
						seen[rel+":"+v] = true
						continue
					}
					t.Errorf("%s: literal %q: a host comes from the relay (its configuration or its answer), not a constant", rel, v)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for k := range allowed {
		if !seen[k] {
			t.Errorf("allowed %s no longer matches: remove it", k)
		}
	}
}
