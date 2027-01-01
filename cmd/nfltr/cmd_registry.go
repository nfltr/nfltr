// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/plugin"
	"github.com/nfltr/nfltr/docs/reference/siteurls"
)

// The registry types are cliapp's; these names keep
// the registry entries short.
type (
	cmdDef         = cliapp.CmdDef
	cmdCategory    = cliapp.Category
	cmdExample     = cliapp.CmdExample
	cmdNote        = cliapp.CmdNote
	cmdGuide       = cliapp.Guide
	subCmd         = cliutil.SubCmd
	helpSection    = cliutil.HelpSection
	commandHelpDoc = cliutil.CommandHelpDoc
)

const (
	catTunnel        = cliapp.CatTunnel
	catManagement    = cliapp.CatManagement
	catOther         = cliapp.CatOther
	audiencePublic   = cliapp.AudiencePublic
	audienceOperator = cliapp.AudienceOperator
	audienceHidden   = cliapp.AudienceHidden
)

// app is nfltr's command line: the client commands, and plugin dispatch for
// the relay and browser commands (nfltr-relay, nfltr-browser).
var app *cliapp.App

func init() {
	app = &cliapp.App{
		Bin:               "nfltr",
		Title:             "nfltr — expose local services to the internet · distributed AI agents in continuous dialog",
		Registry:          registry,
		Handlers:          commandHandlers,
		ExampleGroups:     helpExampleGroups(),
		Footer:            topLevelFooter,
		ReferenceExamples: referenceExamples,
		// Hidden while live callers
		// need them; not part of the v1 surface.
		SubcommandAudience: map[string]cliapp.Audience{
			"org token": audienceHidden, "org join": audienceHidden,
		},
		Docs: cliapp.DocsFiles{
			Title:        "nfltr CLI Reference",
			HTMLPath:     "web/docs/cli.html",
			MDPath:       "docs/reference/nfltr-cli.md",
			Begin:        "<!-- BEGIN GENERATED: nfltr docs generate. Do not edit; run `make docs-generate`. -->",
			End:          "<!-- END GENERATED -->",
			SidebarBegin: "<!-- BEGIN GENERATED SIDEBAR: nfltr docs generate. Do not edit; run `make docs-generate`. -->",
			SidebarEnd:   "<!-- END GENERATED SIDEBAR -->",
			HeadingID:    "commands",
			Heading:      "Commands",
			Intro:        "Generated from the <code>nfltr</code> binary: every public command, its flags as <code>--help</code> prints them, and an example. Run <code>nfltr &lt;command&gt; --help</code> for the same text in your terminal.",
		},
		Plugins:  listedPlugins,
		Fallback: runPlugin,
	}
	cliutil.CommandUsagePrinter = app.PrintCommandUsageWithFlags
}

// generateCommandUsage is app.CommandUsage for the command packages'
// setters. allow:wrapper
func generateCommandUsage(w io.Writer, name string) bool { return app.CommandUsage(w, name) }

// listedPlugins are the plugin commands `nfltr help` lists, with whether
// their binary is installed.
func listedPlugins() []cliapp.Plugin {
	installed := map[string]bool{}
	var out []cliapp.Plugin
	for _, c := range plugin.Commands {
		if c.Desc == "" {
			continue
		}
		if _, ok := installed[c.Binary]; !ok {
			installed[c.Binary] = plugin.Installed(c.Binary)
		}
		out = append(out, cliapp.Plugin{Name: c.Name, Binary: c.Binary, Desc: c.Desc, Installed: installed[c.Binary]})
	}
	return out
}

// runPlugin is plugin dispatch for a command nfltr does not have: only the
// listed plugins (nfltr-relay, nfltr-browser), never any nfltr-<name> on
// PATH; the former orch commands say where they went. Built-ins are
// dispatched before this, so a plugin never shadows one.
func runPlugin(name string, args []string) (int, bool) {
	if msg := plugin.Moved(name); msg != "" {
		fmt.Fprintf(os.Stderr, "nfltr: %s\n", msg)
		return 127, true
	}
	c, ok := plugin.Lookup(name)
	if !ok {
		return 0, false // not a plugin: the unknown-command hint
	}
	code, err := plugin.Run(c, args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nfltr: %v\n", err)
		return 127, true
	}
	return code, true
}

var topLevelFooter = "Quick Start (" + siteurls.URL("/docs/guides/00-getting-started") + `):
  1. nfltr login                                       (browser sign-in; headless: nfltr login --code-file -)
  2. nfltr http 8080                                   (expose a local service)

Environment:
  NFLTR_CONFIG     Config file (default: ~/.config/nfltr/nfltr.json; its machine certificate beside it)
  NFLTR_SERVER     Server address (default: nfltr.xyz:443)

Run 'nfltr <command> --help' for command-specific usage.
`

func helpExampleGroups() []cliapp.HelpGroup {
	return []cliapp.HelpGroup{
		{Title: "HTTP tunnels", Commands: []string{"http"}},
		{Title: "Byte streams between machines", Commands: []string{"serve", "forward", "pipe", "ssh", "cp", "inbox", "send", "receive", "services"}},
		{Title: "Many services, one process", Commands: []string{"up"}},
		{Title: "Management", Commands: []string{"login", "machines", "org", "access", "status"}},
	}
}
