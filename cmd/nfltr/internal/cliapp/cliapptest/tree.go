// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package cliapptest holds the checks both binaries' tests run over their
// command lines (the static docs check is github.com/nfltr/nfltr/docs/reference/doccheck).
// Imported only by tests.
package cliapptest

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
	"github.com/nfltr/nfltr/web/pagesrc"
)

// Tree is bin's full command tree (every audience) as `<bin> docs generate
// --json --all` reports it.
func Tree(bin string) (cliapp.DocTree, error) {
	out, err := exec.Command(bin, "docs", "generate", "--json", "--all").Output()
	if err != nil {
		return cliapp.DocTree{}, err
	}
	var tree cliapp.DocTree
	err = json.Unmarshal(out, &tree)
	return tree, err
}

// PageExists reports whether the site path url (/docs/guides/x) is a page
// under webDir: an .html page or its Markdown page source.
func PageExists(webDir, url string) bool {
	base := filepath.Join(webDir, filepath.FromSlash(strings.TrimPrefix(url, "/")))
	for _, ext := range []string{".html", pagesrc.Ext} {
		if st, err := os.Stat(base + ext); err == nil && st.Mode().IsRegular() {
			return true
		}
	}
	return false
}
