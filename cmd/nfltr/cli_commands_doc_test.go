// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/plugin"
	"github.com/nfltr/nfltr/internal/platform/docgen"
)

// cliCommandsDoc is docs/reference/cli-commands.json: nfltr's command list
// as data, for checks of docs outside this repository (the project site's
// blog and pages) by the
// rules TestDocsExamples applies here.
type cliCommandsDoc struct {
	Commands []cliCommandsDocCommand `json:"commands"`
	// Plugins are the commands nfltr runs from another binary (nfltr-orch,
	// nfltr-relay): their own command lists check them.
	Plugins []string `json:"plugins"`
}

type cliCommandsDocCommand struct {
	Command  string `json:"command"` // e.g. "share", "pipe"
	Audience string `json:"audience"`
	// FlagsListed reports whether --help printed a flag list; when it did
	// not, the command's flags cannot be verified.
	FlagsListed bool                 `json:"flags_listed"`
	Flags       []cliCommandsDocFlag `json:"flags,omitempty"`
}

type cliCommandsDocFlag struct {
	Name    string `json:"name"`
	Default string `json:"default,omitempty"`
}

// TestCLICommandsDocIsCurrent renders docs/reference/cli-commands.json from
// the binary's full command tree (every audience).
func TestCLICommandsDocIsCurrent(t *testing.T) {
	var doc cliCommandsDoc
	for _, c := range docTreeForTest(t).Commands {
		cmd := cliCommandsDocCommand{Command: strings.Join(c.Path, " "), Audience: string(c.Audience), FlagsListed: c.FlagsListed}
		for _, f := range c.Flags {
			cmd.Flags = append(cmd.Flags, cliCommandsDocFlag{Name: f.Name, Default: f.Default})
		}
		doc.Commands = append(doc.Commands, cmd)
	}
	slices.SortFunc(doc.Commands, func(a, b cliCommandsDocCommand) int { return strings.Compare(a.Command, b.Command) })
	for _, p := range plugin.Commands {
		doc.Plugins = append(doc.Plugins, p.Name)
	}
	slices.Sort(doc.Plugins)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Commands) == 0 {
		t.Fatal("the command tree is empty")
	}
	docgen.Check(t, "docs/reference/cli-commands.json", append(out, '\n'))
}
