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

// retiredCommand matches commands and TUI slash commands that no longer
// exist (the phase-graph engine's orch verbs and the orch console; the
// tunnel commands nfltr cat replaced and the commands share, status and
// login absorbed, the a2a and p2p commands; the v1 cut's cat, share, config, groups, replay and
// the org and people verbs it deleted), and this
// repository's own release targets, which users cannot run (`orch diagnose
// relay` once told them to run make standalone-release-production). A slash
// command is not a path: /run/secrets is not /run.
var retiredCommand = regexp.MustCompile(`nfltr (dial|tcp|tcp-connect|shell|ssh-proxy|ssh-config|tail|watch|diagnose|machine|a2a|p2p|cat|share|groups|replay)\b|nfltr config (login|logout|list|set-relay|set-direct)\b|nfltr (machines code|org (approve|bind|revoke|serve)|people (cancel|audit))\b|nfltr org (audit|trust)([^\w-]|$)|nfltr login [^"]*--token\b|share --expires\b|nfltr orch (start|spec|plan|campaign|run|queue|memory|loop|top|deregister|local up|--script)\b|orch task (resume|retry|children|checkpoint|attach)\b|(^|[\s(])/(fleet|run)([^\w/]|$)|make standalone-release`)

// TestCLIStringsNameNoRetiredCommands fails when a string the CLI can print
// tells users to run a retired command (relay start once said "next: /fleet
// launch ... then /run <goal>", the a2a hint said `nfltr orch start task`).
func TestCLIStringsNameNoRetiredCommands(t *testing.T) {
	t.Parallel()
	var hits []string
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if e, ok := n.(ast.Expr); ok {
				if s, ok := stringLit(e); ok && retiredCommand.MatchString(s) {
					hits = append(hits, fset.Position(e.Pos()).String()+": "+retiredCommand.FindString(s))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) > 0 {
		t.Fatalf("CLI strings name retired commands:\n%s", strings.Join(hits, "\n"))
	}
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}
