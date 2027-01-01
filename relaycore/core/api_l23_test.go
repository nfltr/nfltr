// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package core_test

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// l2Dirs and l3Dirs are the layers' packages, from the repository root, each with the
// packages below it but internal/ ones (no API outside their tree) and
// test-support ones (named *test, e.g. relaycoretest, sessiontest: tests'
// rigs, not the layer's contract).
// anonshare is in both: its carriers and chain legs (l2Anonshare)
// are L2's, its rendezvous, codes and pairing session L3's.
var (
	l2Dirs = []string{
		"relay/client/agent", "relay/client/capaddr", "relay/client/connend", "relay/client/dgram", "relay/client/grpcclient",
		"relay/client/handoff", "relay/client/nf1", "relay/client/nfnet", "relay/client/relayoutage",
		"relay/client/relaytrust", "relay/client/rpcclient", "relay/client/tlsend", "relay/proto/wire",
		"relaycore/broker", "relaycore/compose", "relaycore/core/directory", "relaycore/core/frontend",
		"relaycore/core/relaychain", "relaycore/core/relaylist", "relaycore/core/relaystatus",
		"relaycore/core/session", "relaycore/core/stunserve", "relaycore/frontend", "relaycore/platform",
	}
	l3Dirs = []string{
		"relay/client/knock", "relaycore/core/knock", "relaycore/core/nf1anon", "relaycore/core/nf1cap",
		"relaycore/core/pair", "relaycore/core/sharecode", "relaycore/core/sharesecret",
	}
	l2Anonshare = []string{
		"altpath.go", "proof.go", "quic.go", "quic_js.go", "relaygone.go",
		"resume.go", "select.go", "serve.go", "wire.go", "ws.go", "ws_dial.go", "ws_dial_js.go",
	}
)

// TestL2APIGolden and TestL3APIGolden: each layer's exported Go API
// (declarations, no bodies or comments; constants with their values) is
// testdata/l2-api.golden and testdata/l3-api.golden. A change to one is a
// change of the layer's contract: say so in the commit, then
// UPDATE_GOLDEN=1 rewrites the file.
func TestL2APIGolden(t *testing.T) {
	t.Parallel()
	layerGolden(t, "l2", l2Dirs, func(name string) bool { return slices.Contains(l2Anonshare, name) })
}

func TestL3APIGolden(t *testing.T) {
	t.Parallel()
	layerGolden(t, "l3", l3Dirs, func(name string) bool { return !slices.Contains(l2Anonshare, name) })
}

// layerGolden checks the API of dirs' packages, and of anonshare's files
// that inAnonshare keeps, against testdata/<layer>-api.golden.
func layerGolden(t *testing.T, layer string, dirs []string, inAnonshare func(string) bool) {
	const root = "../.."
	var out bytes.Buffer
	fset := token.NewFileSet()
	render := func(dir, name string) {
		f, err := parser.ParseFile(fset, filepath.Join(root, dir, name), nil, parser.SkipObjectResolution)
		must(t, err)
		for _, d := range f.Decls {
			for _, s := range exportedDecls(d, ast.IsExported) {
				var b bytes.Buffer
				must(t, printer.Fprint(&b, fset, s))
				out.WriteString(dir + "/" + name + ": " + strings.Join(strings.Fields(b.String()), " ") + "\n")
			}
		}
	}
	isAPI := func(n string) bool { return strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") }
	for _, top := range dirs {
		must(t, filepath.WalkDir(filepath.Join(root, top), func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.IsDir() {
				return err
			}
			if n := e.Name(); n == "internal" || n == "testdata" || strings.HasSuffix(n, "test") {
				return filepath.SkipDir
			}
			ents, err := os.ReadDir(p)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			for _, f := range ents {
				if isAPI(f.Name()) {
					render(filepath.ToSlash(rel), f.Name())
				}
			}
			return nil
		}))
	}
	ents, err := os.ReadDir(filepath.Join(root, "relaycore/core/anonshare"))
	must(t, err)
	for _, f := range ents {
		if isAPI(f.Name()) && inAnonshare(f.Name()) {
			render("relaycore/core/anonshare", f.Name())
		}
	}
	golden := filepath.Join("testdata", layer+"-api.golden")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		must(t, os.MkdirAll("testdata", 0o755))
		must(t, os.WriteFile(golden, out.Bytes(), 0o644))
	}
	want, err := os.ReadFile(golden)
	must(t, err)
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("%s's API changed (change the contract, then UPDATE_GOLDEN=1 go test -run '^Test%sAPIGolden$' ./relaycore/core):\n%s", strings.ToUpper(layer), strings.ToUpper(layer), lineDiff(string(want), out.String()))
	}
}

// lineDiff names the lines only one of want and got has.
func lineDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	var b strings.Builder
	for _, l := range w {
		if !slices.Contains(g, l) {
			b.WriteString("- " + l + "\n")
		}
	}
	for _, l := range g {
		if !slices.Contains(w, l) {
			b.WriteString("+ " + l + "\n")
		}
	}
	return b.String()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// exportedDecls are d's exported parts, as printable nodes without
// comments or bodies.
func exportedDecls(d ast.Decl, keep func(string) bool) []any {
	var out []any
	switch d := d.(type) {
	case *ast.FuncDecl:
		if d.Recv != nil { // a method: of a kept type, exported
			if !ast.IsExported(d.Name.Name) || !keep(recvName(d.Recv.List[0].Type)) {
				return nil
			}
		} else if !keep(d.Name.Name) {
			return nil
		}
		return []any{&ast.FuncDecl{Recv: d.Recv, Name: d.Name, Type: d.Type}}
	case *ast.GenDecl:
		for _, s := range d.Specs {
			switch s := s.(type) {
			case *ast.TypeSpec:
				if keep(s.Name.Name) {
					c := *s
					c.Doc, c.Comment = nil, nil
					if st, ok := s.Type.(*ast.StructType); ok { // its exported fields only
						fs := &ast.FieldList{}
						for _, f := range st.Fields.List {
							if len(f.Names) == 0 || ast.IsExported(f.Names[0].Name) {
								fs.List = append(fs.List, &ast.Field{Names: f.Names, Type: f.Type, Tag: f.Tag})
							}
						}
						c.Type = &ast.StructType{Fields: fs}
					}
					out = append(out, &ast.GenDecl{Tok: token.TYPE, Specs: []ast.Spec{&c}})
				}
			case *ast.ValueSpec:
				var names []*ast.Ident
				for _, n := range s.Names {
					if keep(n.Name) {
						names = append(names, n)
					}
				}
				if len(names) == 0 {
					continue
				}
				c := &ast.ValueSpec{Names: names, Type: s.Type}
				if d.Tok == token.CONST && len(names) == len(s.Values) {
					c.Values = s.Values
				}
				out = append(out, &ast.GenDecl{Tok: d.Tok, Specs: []ast.Spec{c}})
			}
		}
	}
	return out
}

func recvName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.StarExpr:
		return recvName(e.X)
	case *ast.IndexExpr:
		return recvName(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}
