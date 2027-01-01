// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_docsgen

package main

// `nfltr docs generate` exists only in a -tags nfltr_docsgen build (make
// docs-generate, the tests' binary): the released nfltr has no docs
// command.
func init() {
	registry = append(registry, cmdDef{
		Name:     "docs",
		Desc:     "Generate CLI reference documentation from the command registry",
		Category: catOther,
		Audience: audienceHidden,
		SubCommands: []subCmd{
			{Name: "generate", Usage: "generate [--json] [--all] [--output PATH] [--write DIR | --check DIR]", Desc: "Emit, rewrite or check the generated CLI reference"},
		},
		HelpDoc: func() commandHelpDoc { return app.DocsCommandHelpDoc() },
	})
	app.Registry = registry
	commandHandlers["docs"] = func(args []string) int { return app.DocsCmd(args) }
}
