// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agentcliguard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/nfltr/nfltr"

// notRelayClients name a RelayEnv variable without resolving a relay from it.
var notRelayClients = []string{
	"internal/platform/agentenv", // lists the variables it strips from a child's env
	"relay/client/machinecert",   // declares KeyEnv; machinecred reads it (relay client v0.23.3)
}

// relayModules are the relay's public modules (github.com/nfltr/nfltr/relaycore,
// github.com/nfltr/nfltr/relay/client and /proto), vendored: the check follows
// imports into their vendor/ copies, since an SDK package can read the relay
// env as well as this module's.
var relayModules = []string{"github.com/nfltr/nfltr/relaycore", "github.com/nfltr/nfltr/relay"}

// isRelayModulePath: p is a relay module or one of its packages (used by
// both the import mapping and the vendor walk). allow:wrapper
func isRelayModulePath(p string) bool {
	return slices.ContainsFunc(relayModules, func(m string) bool { return p == m || strings.HasPrefix(p, m+"/") })
}

// workspaceDir is the repository directory of an import path this check
// follows: one of this module's packages or a vendored relay package.
func workspaceDir(ip string) (string, bool) {
	if isRelayModulePath(ip) {
		return strings.CutPrefix(ip, modulePath+"/") // in the tree (stack)
	}
	return strings.CutPrefix(ip, modulePath+"/")
}

// walkedVendorDir: of vendor/, only the relay modules (and the directories
// leading to them) are walked.
func walkedVendorDir(rel string) bool {
	switch rel {
	case "vendor", "vendor/github.com", "vendor/github.com/nfltr":
		return true
	}
	p, ok := strings.CutPrefix(rel, "vendor/")
	return ok && isRelayModulePath(p)
}

// relayLiterals are the quoted RelayEnv names other than HOME and the
// XDG ones, which plenty of non-relay code reads.
var relayLiterals = func() (out []string) {
	for _, k := range RelayEnv {
		if k != "HOME" && !strings.HasPrefix(k, "XDG_") {
			out = append(out, strconv.Quote(k))
		}
	}
	return out
}()

// TestRelayReachingTestPackagesInstallTheGuard fails when a test package
// can resolve a relay from the ambient environment but does not install
// the guard (unguardedRelayTestPackages). make check-test-relay-guard and
// the pre-commit hook run it.
func TestRelayReachingTestPackagesInstallTheGuard(t *testing.T) {
	missing, err := unguardedRelayTestPackages("../../..", notRelayClients)
	if err != nil {
		t.Fatal(err)
	}
	// the other trees of the stack and closed/ guard their own tests
	missing = slices.DeleteFunc(missing, func(p string) bool {
		return slices.ContainsFunc([]string{"relay/", "relaycore/", "send/", "pipe/", "closed/"}, func(t string) bool { return strings.HasPrefix(p+"/", t) })
	})
	if len(missing) > 0 {
		t.Fatalf("%d test package(s) can resolve a relay from the environment or a saved config but do not install agentcliguard; add `func TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }` (or call Install from the existing TestMain):\n  %s", len(missing), strings.Join(missing, "\n  "))
	}
}

// The check reports a test package that reaches a relay-env reader only
// through an import, and accepts one guarded directly or through a shared
// TestMain body.
func TestUnguardedRelayTestPackagesFindsAMissingGuard(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"relayenv/r.go":       "package relayenv\n\nimport \"os\"\n\nvar S = os.Getenv(\"NFLTR_SERVER\")\n",
		"client/c.go":         "package client\n\nimport _ \"" + modulePath + "/relayenv\"\n",
		"client/c_test.go":    "package client\n",
		"guarded/g_test.go":   "package guarded\n\nimport _ \"" + modulePath + "/client\"\n\nfunc TestMain(m *testing.M) { os.Exit(agentcliguard.Run(m)) }\n",
		"shared/main.go":      "package shared\n\nfunc Main() { agentcliguard.Install() }\n",
		"viashared/v_test.go": "package viashared\n\nimport (\n\t_ \"" + modulePath + "/client\"\n\t\"" + modulePath + "/shared\"\n)\n\nfunc TestMain(m *testing.M) { shared.Main() }\n",
		"offline/o.go":        "package offline\n\n// NFLTR_SERVER in a comment is not a read.\n",
		"offline/o_test.go":   "package offline\n",
		"notclient/n.go":      "package notclient\n\nvar strip = []string{\"NFLTR_MACHINE_KEY\"}\n",
		"notclient/n_test.go": "package notclient\n",
	}
	for name, src := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	missing, err := unguardedRelayTestPackages(root, []string{"notclient"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(missing, []string{"client"}) {
		t.Fatalf("missing = %v, want [client]", missing)
	}
}

// unguardedRelayTestPackages lists the test packages under root that can
// resolve a relay but do not install the guard. A package resolves a relay
// when its own non-test code, or any in-repo package it or its tests import
// (transitively), names a RelayEnv variable in a string literal
// (NFLTR_SERVER, NFLTR_MACHINE_KEY, NFLTR_CONFIG, ...); notRelay lists packages
// that name one without reading it. Such a test package must call
// agentcliguard.Run or Install from TestMain, directly or through a shared
// TestMain body. Build constraints are ignored, so the check over-includes;
// it parses source only and needs no `go list`.
func unguardedRelayTestPackages(root string, notRelay []string) ([]string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	type pkg struct {
		imports, testImports []string
		readsRelayEnv        bool
		guarded, hasTests    bool
		hasTestMain          bool
		providesGuard        bool // non-test code calls Run or Install (a shared TestMain body)
	}
	pkgs := map[string]*pkg{}
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel, _ := filepath.Rel(root, path); rel == "vendor" || strings.HasPrefix(filepath.ToSlash(rel), "vendor/") {
				if !walkedVendorDir(filepath.ToSlash(rel)) {
					return filepath.SkipDir
				}
				return nil
			}
			if name := d.Name(); path != root && (name == "vendor" || name == "testdata" || name == "node_modules" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, _ := filepath.Rel(root, filepath.Dir(path))
		rel = filepath.ToSlash(rel)
		p := pkgs[rel]
		if p == nil {
			p = &pkg{}
			pkgs[rel] = p
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		isTest := strings.HasSuffix(path, "_test.go")
		mode := parser.SkipObjectResolution
		if isTest {
			mode = parser.ImportsOnly
		}
		f, err := parser.ParseFile(fset, path, src, mode)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			ip, _ := strconv.Unquote(imp.Path.Value)
			dep, ok := workspaceDir(ip)
			if !ok {
				continue
			}
			if isTest {
				p.testImports = append(p.testImports, dep)
			} else {
				p.imports = append(p.imports, dep)
			}
		}
		text := string(src)
		callsGuard := strings.Contains(text, "agentcliguard.Run(") || strings.Contains(text, "agentcliguard.Install()")
		if isTest {
			p.hasTests = true
			p.guarded = p.guarded || callsGuard
			p.hasTestMain = p.hasTestMain || strings.Contains(text, "func TestMain(")
			return nil
		}
		p.providesGuard = p.providesGuard || callsGuard
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING && slices.Contains(relayLiterals, lit.Value) {
				p.readsRelayEnv = true
			}
			return !p.readsRelayEnv
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	// The guard itself.
	selves := []string{"internal/platform/agentcliguard"}
	for _, dir := range notRelay {
		if pkgs[dir] == nil {
			return nil, fmt.Errorf("notRelayClients names %s, which no longer exists", dir)
		}
		pkgs[dir].readsRelayEnv = false
	}
	for _, self := range selves {
		if pkgs[self] != nil {
			pkgs[self].readsRelayEnv = false
		}
	}
	reaches := map[string]bool{}
	var reach func(string) bool
	reach = func(dir string) bool { // in-repo imports form a DAG
		if v, ok := reaches[dir]; ok {
			return v
		}
		p := pkgs[dir]
		if p == nil {
			return false
		}
		got := p.readsRelayEnv
		for _, dep := range p.imports {
			got = got || reach(dep)
		}
		reaches[dir] = got
		return got
	}
	var missing []string
	for dir, p := range pkgs {
		if p.hasTestMain && !p.guarded {
			// A TestMain that calls a shared body (orchclitest.Main) which installs the guard.
			for _, dep := range append([]string{dir}, p.testImports...) {
				p.guarded = p.guarded || (pkgs[dep] != nil && pkgs[dep].providesGuard)
			}
		}
		if !p.hasTests || p.guarded || slices.Contains(selves, dir) {
			continue
		}
		hit := reach(dir)
		for _, dep := range p.testImports {
			hit = hit || reach(dep)
		}
		if hit {
			missing = append(missing, dir)
		}
	}
	slices.Sort(missing)
	return missing, nil
}
