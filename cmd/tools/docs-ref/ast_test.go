// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package docsref

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// goPackage is one directory's non-test Go files, parsed with comments.
type goPackage struct {
	dir    string // relative to the module root
	fset   *token.FileSet
	files  map[string]*ast.File // by base name
	consts map[string]string    // package-level string constants
}

// parsePackages parses every non-test Go package under the roots
// (relative to root), skipping testdata.
func parsePackages(t *testing.T, root string, roots ...string) []*goPackage {
	t.Helper()
	byDir := map[string]*goPackage{}
	for _, r := range roots {
		err := filepath.WalkDir(filepath.Join(root, r), func(path string, d fs.DirEntry, err error) error {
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
			rel, _ := filepath.Rel(root, filepath.Dir(path))
			p := byDir[rel]
			if p == nil {
				p = &goPackage{dir: rel, fset: token.NewFileSet(), files: map[string]*ast.File{}, consts: map[string]string{}}
				byDir[rel] = p
			}
			f, err := parser.ParseFile(p.fset, path, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			p.files[filepath.Base(path)] = f
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	out := make([]*goPackage, 0, len(byDir))
	for _, p := range byDir {
		p.collectConsts()
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].dir < out[j].dir })
	return out
}

func (p *goPackage) sortedFiles() []string {
	names := make([]string, 0, len(p.files))
	for n := range p.files {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// collectConsts records string constants, resolving ones defined from
// other constants of the package (two passes cover the chains in use).
func (p *goPackage) collectConsts() {
	for range 2 {
		for _, f := range p.files {
			for _, decl := range f.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					continue
				}
				for _, spec := range gen.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, name := range vs.Names {
						if i < len(vs.Values) {
							if s, ok := p.str(vs.Values[i]); ok {
								p.consts[name.Name] = s
							}
						}
					}
				}
			}
		}
	}
}

// str evaluates a string expression: a literal, a package constant, or a
// concatenation of those.
func (p *goPackage) str(e ast.Expr) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.Ident:
		s, ok := p.consts[v.Name]
		return s, ok
	case *ast.ParenExpr:
		return p.str(v.X)
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", false
		}
		a, ok1 := p.str(v.X)
		b, ok2 := p.str(v.Y)
		return a + b, ok1 && ok2
	case *ast.CallExpr: // a conversion such as TaskEventType("x")
		if len(v.Args) == 1 {
			return p.str(v.Args[0])
		}
	}
	return "", false
}

func identName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return v.Sel.Name
	case *ast.StarExpr:
		return identName(v.X)
	}
	return ""
}

// oneLine is a comment or help text on one line, safe in a table cell.
// allow:wrapper
func oneLine(s string) string {
	return strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "|", `\|`)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
