// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package docsref

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/docgen"
)

// citedDocs cite code by path (and line or symbol); a spec README's code
// map abbreviates a directory by a legend ("`X/` = `long/path/`"). Public pages cite
// none (docgen TestPublicGuidesNameNoRepositoryPaths): the evidence for
// their claims is cited here, in the internal specification.
var citedDocs = []string{"spec/*/README.md", "docs/spec/*.md", "docs/e2ee.md"}

var (
	// citation is a backticked path with an extension, an optional :line
	// or :from-to, and an optional symbol in backticks right after it.
	citation = regexp.MustCompile("`([A-Za-z0-9_./-]+\\.(?:go|proto|sh|yaml|yml|json|ts|mjs|sql|html|py))(?::([0-9]+)(?:-([0-9]+))?)?`(?:\\)?:? \\(?`([A-Za-z_][A-Za-z0-9_.()*]*)`)?")
	goIdent  = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	legend   = regexp.MustCompile("`([A-Z]+/)` = `([A-Za-z0-9_./-]+/)`")
	// htmlCode turns <code> in a doc's HTML back into the backticks
	// the citation pattern reads.
	htmlCode = strings.NewReplacer("<code>", "`", "</code>", "`")
)

// externalPrefixes name files of the relay modules, cited by the spec's
// convention (docs/spec/README.md).
var externalPrefixes = []struct{ cite, vendor string }{
	{"relay-core/", "relaycore/"},
	{"relay/client/", "relay/client/"},
	{"relay/proto/", "relay/proto/"},
	{"link/", "vendor/github.com/nfltr/link/"},
}

// TestSpecCitationsResolve fails on a citation in docs/spec/*.md or
// docs/e2ee.md whose file no longer exists, whose line is past the file's
// end, or whose symbol the file no longer contains. A path may be cited
// relative to the repository, or by its trailing components (`hub/hub.go`)
// when exactly one file ends so; relay paths follow docs/spec/README.md.
func TestSpecCitationsResolve(t *testing.T) {
	root := docgen.Root(t)
	index := fileIndex(t, root)
	var docs []string
	for _, g := range citedDocs {
		m, _ := filepath.Glob(filepath.Join(root, g))
		for _, d := range m {
			docs = append(docs, d)
		}
	}
	var problems []string
	checked := 0
	for _, doc := range docs {
		raw, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, doc)
		prefixes := map[string]string{}
		for _, m := range legend.FindAllStringSubmatch(string(raw), -1) {
			prefixes[m[1]] = m[2]
		}
		for n, line := range strings.Split(string(raw), "\n") {
			line = htmlCode.Replace(line)
			for _, m := range citation.FindAllStringSubmatch(line, -1) {
				path, from, to, sym := m[1], m[2], m[3], m[4]
				if k, rest, ok := strings.Cut(path, "/"); ok && prefixes[k+"/"] != "" {
					path = prefixes[k+"/"] + rest
				}
				at := fmt.Sprintf("%s:%d: `%s`", rel, n+1, m[1])
				file, external, problem := resolveCitation(index, path)
				if problem == "no such file" && !strings.Contains(path, "/") && strings.HasSuffix(path, ".json") {
					continue // a state file a program writes at run time, not code
				}
				if problem != "" {
					if !external {
						problems = append(problems, at+": "+problem)
					}
					continue
				}
				checked++
				body, err := os.ReadFile(filepath.Join(root, file))
				if err != nil {
					t.Fatal(err)
				}
				lines := bytes.Count(body, []byte("\n")) + 1
				for _, l := range []string{from, to} {
					if external {
						break
					}
					if v, _ := strconv.Atoi(l); l != "" && v > lines {
						problems = append(problems, fmt.Sprintf("%s:%s: line %d is past the end of %s (%d lines)", at, l, v, file, lines))
					}
				}
				if sym != "" && !strings.HasPrefix(sym, "Test") && !strings.HasPrefix(sym, "Benchmark") {
					ids := goIdent.FindAllString(sym, -1)
					if last := ids[len(ids)-1]; !regexp.MustCompile(`\b` + last + `\b`).Match(body) {
						problems = append(problems, fmt.Sprintf("%s: %s does not contain `%s`", at, file, last))
					}
				}
			}
		}
	}
	if checked < 60 {
		t.Fatalf("checked only %d citations; the citation pattern no longer matches the docs", checked)
	}
	t.Logf("checked %d citations", checked)
	if len(problems) > 0 {
		t.Fatalf("%d stale code citation(s) (fix the doc to cite what the code is now):\n%s", len(problems), strings.Join(problems, "\n"))
	}
}

// resolveCitation maps a cited path to one file (relative to root).
// external reports a path in the relay repositories that their vendored
// copy cannot show (a test, or a package this module does not link).
func resolveCitation(index map[string][]string, path string) (file string, external bool, problem string) {
	candidates := []string{path}
	for _, p := range externalPrefixes {
		if rest, ok := strings.CutPrefix(path, p.cite); ok {
			external = true
			candidates = nil
			if p.vendor != "" {
				candidates = []string{p.vendor + rest}
			}
		}
	}
	if strings.HasPrefix(path, "relay/") && !external {
		// Older citations: relay/<file>.go is the closed relay server's relay
		// package, not vendored: unchecked.
		external = true
		candidates = nil
	}
	for _, c := range candidates {
		if _, ok := index["="+c]; ok {
			return c, external, ""
		}
	}
	if external {
		return "", true, "not in the vendored relay modules"
	}
	matches := index["/"+path]
	if !strings.Contains(path, "/") {
		matches = index[path]
	}
	switch {
	case len(matches) == 1:
		return matches[0], strings.HasPrefix(matches[0], "vendor/"), ""
	case len(matches) > 1:
		ours := 0
		for _, m := range matches {
			if !strings.HasPrefix(m, "vendor/") {
				file, ours = m, ours+1
			}
		}
		if ours == 1 {
			return file, false, ""
		}
		// Several files end so: the doc's context names which; the file
		// exists, its line and symbol go unchecked.
		return "", true, "ambiguous"
	}
	// A relay-repository test or package the vendored copy omits.
	return "", strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "core/") || strings.HasPrefix(path, "frontend/") || strings.HasPrefix(path, "services/"), "no such file"
}

// fileIndex maps "=" and each file's repository path to it, and each base
// name and "/"-prefixed path suffix to the files ending so.
func fileIndex(t *testing.T, root string) map[string][]string {
	t.Helper()
	index := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", ".claude":
				return filepath.SkipDir
			}
			return nil
		}
		rel = filepath.ToSlash(rel)
		index["="+rel] = []string{rel}
		parts := strings.Split(rel, "/")
		index[parts[len(parts)-1]] = append(index[parts[len(parts)-1]], rel)
		for i := 1; i < len(parts)-1; i++ {
			suffix := "/" + strings.Join(parts[i:], "/")
			index[suffix] = append(index[suffix], rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return index
}
