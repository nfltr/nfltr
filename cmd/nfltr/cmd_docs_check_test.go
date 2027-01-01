// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/docs/reference"
	"github.com/nfltr/nfltr/docs/reference/doccheck"
)

// docsCheckedFiles are the user docs: the docs pages, the repo reference,
// the repo guides and the spec (the site, blog and products.yaml are
// in the operator's private repository, checked there by the same doccheck against
// the vendored cli-commands.json). Records (docs/decisions,
// audits, plans) describe the past and are not checked.
var docsCheckedFiles = []string{
	"web/docs/*.html", "web/docs/guides/*.md", "web/docs/features/*.html",
	"README.md", "docs/reference/nfltr-cli.md", "docs/e2ee.md", "docs/guides/*.md", "docs/spec/*.md",
}

// TestDocsExamples is the static docs check (doccheck) of nfltr's docs
// against cli-commands.json, which TestCLICommandsDocIsCurrent keeps equal
// to the binary's command tree. Failures are file:line.
//
// A block that is deliberately not a runnable command is marked
// `<!-- nfltr-doccheck: skip <reason> -->` on the line before it; a whole
// file with `<!-- nfltr-doccheck: skip-file <reason> -->`.
func TestDocsExamples(t *testing.T) {
	check, err := doccheck.FromReference(reference.CLICommands)
	if err != nil {
		t.Fatal(err)
	}
	check.Targets = dialTargets()
	if err := check.Repo(filepath.Join("..", ".."), docsCheckedFiles); err != nil {
		t.Fatal(err)
	}
	if check.Commands < 200 {
		t.Fatalf("checked only %d nfltr commands; extraction broke", check.Commands)
	}
	if len(check.Problems) > 0 {
		t.Fatalf("%d docs problems (%d commands checked):\n%s", len(check.Problems), check.Commands, strings.Join(check.Problems, "\n"))
	}
}
