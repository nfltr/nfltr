// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/plugin"
	"github.com/nfltr/nfltr/internal/platform/execstub"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// helpSweepSecretEnv are the environment variables that hold secrets some
// nfltr flag reads as its default. Help must show where a default comes
// from, never its value.
var helpSweepSecretEnv = []string{
	"NFLTR_API_KEY", "NFLTR_A2A_API_KEY", "NFLTR_HOST_LOCAL_API_KEY", "NFLTR_LIVE_TEST_API_KEY",
	"NFLTR_SHELL_PASSWORD", "NFLTR_BASIC_AUTH", "NFLTR_SHARE_AUTH",
	"NFLTR_OPENAI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "CURSOR_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN",
	"REDIS_PASSWORD", "S2S_TOKEN", "WG_PRIVATE_KEY", "RPC_SESSION_SECRET", "GITHUB_TOKEN",
}

// helpSweepExtra are visible nested commands the completion tree does not list.
var helpSweepExtra [][]string

// helpSweepStubs are the programs a help request must never run: the
// clipboard, notification and agent CLIs, git, ssh and docker.
var helpSweepStubs = []string{
	"pbcopy", "pbpaste", "xclip", "xsel", "wl-copy", "wl-paste", "clip", "powershell",
	"osascript", "notify-send", "terminal-notifier",
	"claude", "codex", "cursor-agent", "cursor", "agent", "copilot", "git", "ssh", "docker", "open", "xdg-open",
}

// TestHelpSweep runs `--help` on every command main dispatches and every
// subcommand, in a private HOME with no relay. For every visible command
// it must exit 0, print usage listing every flag the command registers,
// run no clipboard, agent or other external program, open no connection,
// write no file, and never print a secret or environment-derived default
// (`nfltr mcp --help` once printed NFLTR_API_KEY; `config check --help`
// ran the check; `--server` help showed the caller's $NFLTR_SERVER).
func TestHelpSweep(t *testing.T) {
	dir := t.TempDir()
	bin := nfltrtestbin.Build(t)

	visible, children := helpSweepVisible(t)
	invocations := append([][]string(nil), visible...)
	strict := map[string]bool{}
	for _, v := range visible {
		strict[strings.Join(v, " ")] = true
	}
	for _, c := range registry {
		invocations = append(invocations, []string{c.Name})
	}
	for _, c := range plugin.Commands { // through plugin dispatch, as installed
		invocations = append(invocations, []string{c.Name})
	}
	invocations = dedupeInvocations(invocations)
	if len(strict) < 40 { // 47 once orch left (the orch plugin, a separate repository)
		t.Fatalf("found only %d visible commands to check; the completion tree changed", len(strict))
	}
	flagsByPath := helpSweepRegisteredFlags(t)

	stubDir := filepath.Join(dir, "stubs")
	hits := filepath.Join(dir, "stub-hits")
	if err := os.Mkdir(stubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range helpSweepStubs {
		execstub.Write(t, filepath.Join(stubDir, name), "#!/bin/sh\necho \"$0 $*\" >> "+strconv.Quote(hits)+"\nexit 1\n")
	}

	// A stand-in relay: every server/proxy variable points here, so any
	// connection a help request opens is counted.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	var dials atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = c.Close()
		}
	}()
	relay := ln.Addr().String()

	const sentinel = "nfltr-help-sentinel"
	baseEnv := []string{"PATH=" + stubDir, "NO_COLOR=1",
		"NFLTR_SERVER=" + relay, "NFLTR_PROXY_URL=http://" + relay}
	for _, k := range helpSweepSecretEnv {
		baseEnv = append(baseEnv, k+"="+sentinel+"-"+k)
	}

	var mu sync.Mutex
	var problems []string
	report := func(args []string, format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		problems = append(problems, "nfltr "+strings.Join(args, " ")+" --help: "+fmt.Sprintf(format, a...))
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, args := range invocations {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			home := filepath.Join(dir, "home", strconv.Itoa(i))
			if err := os.MkdirAll(home, 0o755); err != nil {
				t.Error(err)
				return
			}
			ctx, cancel := stalltest.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, append(append([]string(nil), args...), "--help")...)
			cmd.Env = append([]string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "XDG_DATA_HOME=" + home,
				"XDG_STATE_HOME=" + home, "XDG_CACHE_HOME=" + home, "NFLTR_STATE_DIR=" + home, "TMPDIR=" + home}, baseEnv...)
			cmd.Dir, cmd.WaitDelay = home, 20*time.Second // only against a child that keeps the pipe
			cmd.Stdin = strings.NewReader("")             // a pipe, not /dev/null: stdio servers refuse /dev/null before parsing flags
			outBytes, runErr := cmd.CombinedOutput()
			out := string(outBytes)
			for line := range strings.SplitSeq(out, "\n") {
				if strings.Contains(line, sentinel) {
					report(args, "printed a secret: %s", strings.TrimSpace(line))
				}
			}
			key := strings.Join(args, " ")
			if !strict[key] {
				return
			}
			if runErr != nil {
				report(args, "exit: %v", runErr)
			}
			if !strings.Contains(strings.ToLower(out), "usage") {
				report(args, "printed no usage:\n%s", out)
			}
			// rpc-server and dogfood are internal names, and this machine's
			// hostname-derived agent id differs per machine; the public
			// reference is generated from this help.
			for _, bad := range []string{"panic:", "flag provided but not defined", relay, "rpc-server", "dogfood", cliutil.DerivedAgentID()} {
				if strings.Contains(out, bad) {
					report(args, "output contains %q", bad)
				}
			}
			for _, sub := range children[key] {
				if !regexp.MustCompile(`(?m)\b` + regexp.QuoteMeta(sub) + `\b`).MatchString(out) {
					report(args, "help omits subcommand %q", sub)
				}
			}
			for _, name := range flagsByPath[key] {
				if !regexp.MustCompile(`(?m)(^|[\s,\[(])--?` + regexp.QuoteMeta(name) + `([\s=,\])]|$)`).MatchString(out) {
					report(args, "help omits registered flag --%s", name)
				}
			}
			var written []string
			_ = filepath.WalkDir(home, func(p string, _ fs.DirEntry, _ error) error {
				if p != home {
					written = append(written, strings.TrimPrefix(p, home))
				}
				return nil
			})
			if len(written) > 0 {
				report(args, "wrote files: %v", written)
			}
		}()
	}
	wg.Wait()
	if b, err := os.ReadFile(hits); err == nil {
		problems = append(problems, "help ran external programs:\n"+string(b))
	}
	if n := dials.Load(); n > 0 {
		problems = append(problems, fmt.Sprintf("help opened %d connection(s) to the relay", n))
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("%d help problem(s):\n%s", len(problems), strings.Join(problems, "\n"))
	}
}

// helpSweepVisible returns every visible command path, from nfltr's
// completion tree (which TestCommandDispatchMatchesRegistry keeps equal to
// dispatch) plus helpSweepExtra, and each path's subcommands.
func helpSweepVisible(t *testing.T) (paths [][]string, children map[string][]string) {
	t.Helper()
	children = map[string][]string{}
	var walk func(prefix []string, nodes []cliapp.CompSub)
	walk = func(prefix []string, nodes []cliapp.CompSub) {
		for _, n := range nodes {
			path := append(append([]string(nil), prefix...), n.Name)
			paths = append(paths, path)
			if len(prefix) > 0 {
				k := strings.Join(prefix, " ")
				children[k] = append(children[k], n.Name)
			}
			walk(path, n.Subs)
		}
	}
	walk(nil, app.CompletionTree())
	return append(paths, helpSweepExtra...), children
}

func dedupeInvocations(in [][]string) [][]string {
	seen := map[string]bool{}
	var out [][]string
	for _, args := range in {
		if k := strings.Join(args, " "); !seen[k] {
			seen[k] = true
			out = append(out, args)
		}
	}
	return out
}

// helpSweepRegisteredFlags maps a command path ("pipe") to the
// flag names registered on every `flag.NewFlagSet("nfltr <path>", ...)` in
// the nfltr source, following helper functions the FlagSet is passed to
// (cliutil.SecretEnvStringVar, ...). Flag names that are not
// string literals at some call site are skipped.
func helpSweepRegisteredFlags(t *testing.T) map[string][]string {
	t.Helper()
	funcs := map[string][]*ast.FuncDecl{}
	var files []*ast.File
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testapps" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		// cmd_docs_flags.go holds docs-only FlagSet sketches, not commands.
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasPrefix(d.Name(), "cmd_docs") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		files = append(files, f)
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
				funcs[fn.Name.Name] = append(funcs[fn.Name.Name], fn)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Functions production code never reaches (test-only helpers and what
	// only they call) build no command's FlagSet: drop unreferenced
	// functions until none is left.
	refs := map[string]int{}
	countIdents := func(n ast.Node, delta int) {
		ast.Inspect(n, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				refs[id.Name] += delta
			}
			return true
		})
	}
	for _, f := range files {
		countIdents(f, 1)
	}
	dead := map[*ast.FuncDecl]bool{}
	for changed := true; changed; {
		changed = false
		for name, decls := range funcs {
			for _, fn := range decls {
				if !dead[fn] && fn.Recv == nil && refs[name] <= len(decls) && name != "main" && name != "init" {
					dead[fn], changed = true, true
					countIdents(fn.Body, -1)
				}
			}
		}
	}
	byPath := map[string]map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Body != nil && !dead[fn] {
				collectFlagSets(fn.Body, funcs, byPath)
			}
		}
	}
	out := map[string][]string{}
	for path, names := range byPath {
		for n := range names {
			out[path] = append(out[path], n)
		}
		sort.Strings(out[path])
	}
	return out
}

// collectFlagSets records the flags of every `x := flag.NewFlagSet("nfltr
// <path>", ...)` inside body under <path>.
func collectFlagSets(body *ast.BlockStmt, funcs map[string][]*ast.FuncDecl, byPath map[string]map[string]bool) {
	{
		ast.Inspect(body, func(n ast.Node) bool {
			body, ok := n.(*ast.BlockStmt)
			if !ok {
				return true
			}
			for _, stmt := range body.List {
				assign, ok := stmt.(*ast.AssignStmt)
				if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
					continue
				}
				call, ok := assign.Rhs[0].(*ast.CallExpr)
				if !ok || !isSelector(call.Fun, "flag", "NewFlagSet") || len(call.Args) == 0 {
					continue
				}
				name, ok := stringLit(call.Args[0])
				id, isIdent := assign.Lhs[0].(*ast.Ident)
				if !ok || !isIdent || !strings.HasPrefix(name, "nfltr ") {
					continue
				}
				path := strings.TrimPrefix(name, "nfltr ")
				if byPath[path] == nil {
					byPath[path] = map[string]bool{}
				}
				collectFlagNames(body, id.Name, nil, funcs, byPath[path], 0)
			}
			return true
		})
	}
}

var flagDefiners = map[string]int{ // method -> index of the flag name argument
	"String": 0, "Bool": 0, "Int": 0, "Int64": 0, "Uint": 0, "Uint64": 0, "Float64": 0, "Duration": 0, "Func": 0, "BoolFunc": 0,
	"StringVar": 1, "BoolVar": 1, "IntVar": 1, "Int64Var": 1, "UintVar": 1, "Uint64Var": 1, "Float64Var": 1, "DurationVar": 1, "Var": 1, "TextVar": 1,
}

// collectFlagNames adds the flags registered on FlagSet variable fsVar
// inside node, resolving flag-name parameters through binds and following
// calls that pass fsVar to a helper.
func collectFlagNames(node ast.Node, fsVar string, binds map[string]string, funcs map[string][]*ast.FuncDecl, into map[string]bool, depth int) {
	if depth > 6 {
		return
	}
	resolve := func(e ast.Expr) (string, bool) {
		if s, ok := stringLit(e); ok {
			return s, true
		}
		if id, ok := e.(*ast.Ident); ok {
			s, ok := binds[id.Name]
			return s, ok
		}
		return "", false
	}
	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == fsVar {
				if i, ok := flagDefiners[sel.Sel.Name]; ok && i < len(call.Args) {
					if name, ok := resolve(call.Args[i]); ok {
						into[name] = true
					}
				}
				return true
			}
		}
		fsArg := -1
		for i, a := range call.Args {
			if id, ok := a.(*ast.Ident); ok && id.Name == fsVar {
				fsArg = i
			}
		}
		if fsArg < 0 {
			return true
		}
		var callee string
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			callee = fn.Name
		case *ast.SelectorExpr:
			callee = fn.Sel.Name
		}
		for _, decl := range funcs[callee] {
			params := paramNames(decl)
			if fsArg >= len(params) {
				continue
			}
			inner := map[string]string{}
			for i, a := range call.Args {
				if i < len(params) {
					if s, ok := resolve(a); ok {
						inner[params[i]] = s
					}
				}
			}
			collectFlagNames(decl.Body, params[fsArg], inner, funcs, into, depth+1)
		}
		return true
	})
}

func paramNames(fn *ast.FuncDecl) []string {
	var out []string
	for _, field := range fn.Type.Params.List {
		if len(field.Names) == 0 {
			out = append(out, "_")
		}
		for _, n := range field.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

func isSelector(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	return ok && x.Name == pkg && sel.Sel.Name == name
}
