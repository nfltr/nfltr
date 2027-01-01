// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The carriers' model<->code map: every field of every
// struct in the carrier code (stateFiles; in rendezvous.go, the types
// stateTypes names) has a row in spec/README.md's carrier state map,
// naming the model variable it is (`Spec.var`, checked to be one of that
// spec's VARIABLES) or "abstracted: <why safe>"; a row naming no field is
// a ghost. make check-spec-drift runs it, so a new carrier buffer, queue
// or state without a row fails.

// stateFiles are the carrier code: every struct type in them.
var stateFiles = []string{"client.go", "quic.go", "serve.go", "ws.go"}

// stateTypes are the carrier's types in files that hold others too.
var stateTypes = map[string][]string{"rendezvous.go": {"box", "RelayEnd"}}

// stateMapHeading starts the map's table in spec/README.md.
const stateMapHeading = "### Carrier state map"

// TestCarrierStateMap checks the map against the code and the specs.
func TestCarrierStateMap(t *testing.T) {
	t.Parallel()
	fields := map[string]bool{} // "Type.field"
	fs := token.NewFileSet()
	for _, f := range append(slices.Clone(stateFiles), "rendezvous.go") {
		file, err := parser.ParseFile(fs, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		only := stateTypes[f]
		for _, d := range file.Decls { // top-level types only: a function's own are its locals
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.TYPE {
				continue
			}
			for _, sp := range g.Specs {
				ts := sp.(*ast.TypeSpec)
				st, ok := ts.Type.(*ast.StructType)
				if !ok || only != nil && !slices.Contains(only, ts.Name.Name) {
					continue
				}
				for _, fl := range st.Fields.List {
					names := fl.Names
					if len(names) == 0 { // embedded: its type's name
						n := typeName(fl.Type)
						fields[ts.Name.Name+"."+n] = true
						continue
					}
					for _, n := range names {
						fields[ts.Name.Name+"."+n.Name] = true
					}
				}
			}
		}
	}
	for _, e := range stateMapErrors(fields, readStateMap(t), func(spec string) []string { return specVariables(t, spec) }) {
		t.Error(e)
	}
}

// stateMapErrors is what is wrong with rows ("Type.field" -> model
// column) against the code's fields and the specs' variables (vars).
func stateMapErrors(fields map[string]bool, rows map[string]string, vars func(string) []string) []string {
	var errs []string
	known := map[string][]string{}
	for k, what := range rows {
		if !fields[k] {
			errs = append(errs, fmt.Sprintf("spec/README.md %s: %s is no field of the carrier code (a ghost row)", stateMapHeading, k))
		}
		if strings.HasPrefix(what, "abstracted: ") && len(what) > len("abstracted: ")+10 {
			continue
		}
		refs := specRef.FindAllStringSubmatch(what, -1)
		if len(refs) == 0 {
			errs = append(errs, fmt.Sprintf("spec/README.md %s: %s maps to %q: name its model variable (`Spec.var`) or say \"abstracted: <why safe>\"", stateMapHeading, k, what))
		}
		for _, r := range refs {
			if known[r[1]] == nil {
				known[r[1]] = vars(r[1])
			}
			if !slices.Contains(known[r[1]], r[2]) {
				errs = append(errs, fmt.Sprintf("spec/README.md %s: %s maps to %s.%s, no variable of spec/%s.tla", stateMapHeading, k, r[1], r[2], r[1]))
			}
		}
	}
	for k := range fields {
		if _, ok := rows[k]; !ok {
			errs = append(errs, fmt.Sprintf("%s has no row in spec/README.md %s: name the model variable it is, or why it is safe to abstract", k, stateMapHeading))
		}
	}
	slices.Sort(errs)
	return errs
}

// specRef is a model column's variable: `Spec.var`.
var specRef = regexp.MustCompile("`([A-Z][A-Za-z]+)\\.([a-z][A-Za-z]*)`")

// TestCarrierStateMapCatches: the map's check refuses a field without a
// row (a new buffer), a ghost row, a variable its spec does not have, and
// a row that names neither a variable nor why it is abstracted.
func TestCarrierStateMapCatches(t *testing.T) {
	t.Parallel()
	vars := func(spec string) []string {
		if spec == "CarrierDrain" {
			return []string{"back", "pw"}
		}
		return []string{}
	}
	fields := map[string]bool{"HTTPMailbox.backlog": true, "HTTPMailbox.cur": true}
	good := map[string]string{"HTTPMailbox.backlog": "`CarrierDrain.back`", "HTTPMailbox.cur": "`CarrierDrain.pw` (the carrier)"}
	if errs := stateMapErrors(fields, good, vars); len(errs) != 0 {
		t.Fatalf("a whole map refused: %q", errs)
	}
	for _, c := range []struct {
		name   string
		fields map[string]bool
		rows   map[string]string
		want   string
	}{
		{"new buffer", map[string]bool{"HTTPMailbox.backlog": true, "HTTPMailbox.cur": true, "HTTPMailbox.held": true}, good, "HTTPMailbox.held has no row"},
		{"ghost", map[string]bool{"HTTPMailbox.backlog": true}, good, "HTTPMailbox.cur is no field"},
		{"unknown variable", fields, map[string]string{"HTTPMailbox.backlog": "`CarrierDrain.queue`", "HTTPMailbox.cur": "`CarrierDrain.pw`"}, "no variable of spec/CarrierDrain.tla"},
		{"unknown spec", fields, map[string]string{"HTTPMailbox.backlog": "`Nowhere.back`", "HTTPMailbox.cur": "`CarrierDrain.pw`"}, "no variable of spec/Nowhere.tla"},
		{"no reason", fields, map[string]string{"HTTPMailbox.backlog": "abstracted: ok", "HTTPMailbox.cur": "`CarrierDrain.pw`"}, "or say \"abstracted"},
	} {
		errs := stateMapErrors(c.fields, c.rows, vars)
		if !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, c.want) }) {
			t.Errorf("%s: not refused (want %q): %q", c.name, c.want, errs)
		}
	}
}

func typeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return typeName(x.X)
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.Ident:
		return x.Name
	}
	return "?"
}

// readStateMap is the map's rows: "Type.field" (the first column's
// backquoted names, several per row allowed) to the second column.
func readStateMap(t *testing.T) map[string]string {
	f, err := os.Open("../../spec/README.md")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows := map[string]string{}
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case l == stateMapHeading:
			in = true
			continue
		case !in:
			continue
		case strings.HasPrefix(l, "#"):
			in = false
			continue
		case !strings.HasPrefix(l, "| `"):
			continue
		}
		cols := strings.Split(l, " | ")
		if len(cols) < 2 {
			t.Errorf("spec/README.md %s: a row without a model column: %s", stateMapHeading, l)
			continue
		}
		what := strings.TrimSuffix(strings.Join(cols[1:], " | "), " |")
		for _, m := range regexp.MustCompile("`([A-Za-z0-9]+\\.[A-Za-z0-9]+)`").FindAllStringSubmatch(cols[0], -1) {
			if _, dup := rows[m[1]]; dup {
				t.Errorf("spec/README.md %s: %s twice", stateMapHeading, m[1])
			}
			rows[m[1]] = what
		}
	}
	if len(rows) == 0 {
		t.Errorf("spec/README.md has no %s", stateMapHeading)
	}
	return rows
}

// specVariables is spec/<name>.tla's VARIABLES.
func specVariables(t *testing.T, name string) []string {
	b, err := os.ReadFile("../../spec/" + name + ".tla") // #nosec G304 -- a spec the map names
	if err != nil {
		t.Errorf("the state map names spec/%s.tla: %v", name, err)
		return []string{}
	}
	s := string(b)
	i := strings.Index(s, "\nVARIABLES")
	if i < 0 {
		return []string{}
	}
	s = s[i+len("\nVARIABLES"):]
	if j := strings.Index(s, "\n\n"); j >= 0 {
		s = s[:j]
	}
	var vs []string
	for _, l := range strings.Split(s, "\n") {
		l, _, _ = strings.Cut(l, "\\*")
		for _, v := range strings.Split(l, ",") {
			if v = strings.TrimSpace(v); v != "" {
				vs = append(vs, v)
			}
		}
	}
	return vs
}
