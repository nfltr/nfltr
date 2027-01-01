// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package cliapp is nfltr's command machinery: the
// command registry types, dispatch, the top-level and per-command help,
// shell completion, the unknown-command hint and `docs generate`. Each
// binary builds one App from its own registry and handlers, so a binary
// links only its own commands.
package cliapp

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// Category groups commands in help and demo output.
type Category string

const (
	CatTunnel     Category = "Tunnel Commands"
	CatManagement Category = "Management Commands"
	CatOther      Category = "Other"
)

// categoryOrder defines the display order of categories.
var categoryOrder = []Category{CatTunnel, CatManagement, CatOther}

// CmdExample is a single labeled example for a command.
type CmdExample struct {
	Label   string // e.g. "Expose SSH"
	Command string // e.g. "nfltr serve 22 --agent my-ssh"
}

// CmdNote is a context note shown after examples.
type CmdNote struct {
	Text string
}

// DemoSection describes how a command appears in "nfltr demo".
type DemoSection struct {
	Title       string       // section title
	Description string       // section description
	SubSections []DemoSubSec // optional grouped examples
	Examples    []CmdExample // ungrouped examples
	Notes       []CmdNote    // notes
	ExtraBlock  string       // optional literal block shown after notes
}

// DemoSubSec groups examples under a sub-heading in the demo.
type DemoSubSec struct {
	Title    string
	Examples []CmdExample
}

// Audience says who a command is for. It decides where the command appears:
// public commands are in the help, completion and the public reference
// (web/docs/cli.html, docs/reference/nfltr-cli.md); operator
// commands are in the help and completion but never in the public reference;
// hidden commands dispatch and answer --help but appear nowhere.
type Audience string

const (
	AudiencePublic   Audience = "public"
	AudienceOperator Audience = "operator"
	AudienceHidden   Audience = "hidden"
)

// Guide is a task tutorial linked from a command's reference entry.
type Guide struct {
	Title string
	URL   string // site path, e.g. /docs/guides/share-local-app
}

// CmdDef is the single source of truth for a CLI command.
type CmdDef struct {
	Name        string   // e.g. "http"
	Desc        string   // one-line description for help summary
	Category    Category // grouping for help text
	SubCommands []cliutil.SubCmd
	HelpDoc     cliutil.CommandHelpDocProvider

	// Demo controls how the command appears in "nfltr demo".
	// Nil means the command is not shown in the demo.
	Demo *DemoSection

	// HelpExamples are shown in the top-level help text.
	// Nil means no examples shown.
	HelpExamples []CmdExample

	// Audience says who the command is for; see Audience.
	Audience Audience

	// Guides are the task tutorials the public reference links from this
	// command's entry.
	Guides []Guide

	// Tree is the command's nested subcommand tree when it is deeper than
	// SubCommands (orch); completion and the reference walk it.
	Tree func() []CompSub
}

// HelpGroup is a titled group of commands whose examples the top-level help
// shows.
type HelpGroup struct {
	Title    string
	Commands []string
}

// Plugin is a command of another binary that `nfltr <command>` runs through
// plugin dispatch; nfltr's help and completion list it.
type Plugin struct {
	Name, Binary, Desc string
	Installed          bool
}

// App is one binary's command line.
type App struct {
	// Bin is the binary's file name ("nfltr").
	Bin string
	// Title is the top-level help's line under the logo.
	Title    string
	Registry []CmdDef
	Handlers map[string]func([]string) int
	// SubcommandAudience overrides the audience of a nested command path
	// (space separated, without "nfltr"); a path not listed takes the
	// audience of its nearest listed ancestor, else of its top-level command.
	SubcommandAudience map[string]Audience
	// ExampleGroups order the top-level help's examples.
	ExampleGroups []HelpGroup
	// Footer closes the top-level help (quick start, environment).
	Footer string
	// ReferenceExamples is the example of a command path in the reference
	// when its --help has none to take.
	ReferenceExamples map[string]string
	// DocsFlags prints, for `docs flags <name>`, a flag set whose command's
	// --help shows something else.
	DocsFlags map[string]func(w io.Writer)
	// Docs is where `docs generate --write|--check` writes this binary's
	// reference.
	Docs DocsFiles
	// Plugins are the other binaries' commands help and completion list.
	Plugins func() []Plugin
	// Fallback runs a command the registry does not have (plugin dispatch);
	// ok=false means there is none.
	Fallback func(name string, args []string) (code int, ok bool)
}

// Main dispatches `<bin> <command> [args...]` and returns the exit code.
func (a *App) Main(args []string) int {
	if len(args) == 0 {
		a.TopLevelUsage(os.Stderr)
		return 1
	}
	name := args[0]
	switch name {
	case cliutil.FlagHelp, cliutil.FlagHelpChar, cliutil.FlagHelpAlt:
		name = "help"
	case "--version", "-v":
		name = "version"
	}
	if handler, ok := a.Handlers[name]; ok {
		code := handler(args[1:])
		// A help request that printed usage is not a failure, although
		// flag.ErrHelp and the subcommand routers return 1 or 2.
		if cliutil.WantsHelp(args[1:]) {
			code = 0
		}
		return code
	}
	if a.Fallback != nil {
		if code, ok := a.Fallback(name, args[1:]); ok {
			return code
		}
	}
	fmt.Fprintln(os.Stderr, a.UnknownCommandHint(args[0]))
	return 1
}

// PrintCommandUsageWithFlags renders the registry-driven help for the
// command named `name`, then appends a `Flags:` section listing every flag
// registered on `fs` (via fs.PrintDefaults). Used by commands whose `--help`
// would otherwise hide newly-added flags from operators.
func (a *App) PrintCommandUsageWithFlags(name string, fs *flag.FlagSet) {
	if !a.CommandUsage(os.Stderr, name) {
		_, _ = fmt.Fprintln(os.Stderr, "nfltr "+name+" --help")
	}
	if fs == nil {
		return
	}
	_, _ = fmt.Fprintln(os.Stderr, "Flags:")
	prevOut := fs.Output()
	fs.SetOutput(os.Stderr)
	fs.PrintDefaults()
	fs.SetOutput(prevOut)
	_, _ = fmt.Fprintln(os.Stderr)
}

// PathAudience returns the audience of a command path such as ["orch",
// "fleet", "setup"].
func (a *App) PathAudience(path []string) Audience {
	for n := len(path); n > 1; n-- {
		if aud, ok := a.SubcommandAudience[strings.Join(path[:n], " ")]; ok {
			return aud
		}
	}
	if len(path) > 0 {
		if c := a.Lookup(path[0]); c != nil {
			return c.Audience
		}
	}
	return AudienceHidden
}

// VisibleCommands returns the registry entries shown to users.
func (a *App) VisibleCommands() []CmdDef {
	out := make([]CmdDef, 0, len(a.Registry))
	for _, c := range a.Registry {
		if c.Audience != AudienceHidden {
			out = append(out, c)
		}
	}
	return out
}

// Lookup returns the CmdDef for a given command name.
func (a *App) Lookup(name string) *CmdDef {
	for i := range a.Registry {
		if a.Registry[i].Name == name {
			return &a.Registry[i]
		}
	}
	return nil
}

// CommandsByCategory returns commands grouped by category in display order.
func (a *App) CommandsByCategory() []struct {
	Category Category
	Commands []CmdDef
} {
	m := make(map[Category][]CmdDef)
	for _, c := range a.VisibleCommands() {
		m[c.Category] = append(m[c.Category], c)
	}
	var result []struct {
		Category Category
		Commands []CmdDef
	}
	for _, cat := range categoryOrder {
		if cmds, ok := m[cat]; ok {
			result = append(result, struct {
				Category Category
				Commands []CmdDef
			}{cat, cmds})
		}
	}
	return result
}

// helpMark is the nfltr mark (internal/platform/brand/nfltr.svg) in
// box-drawing characters: the arch in the default foreground and, when color
// is true, the post in the accent #2457F5.
func helpMark(color bool) string {
	post := func(s string) string {
		if !color {
			return s
		}
		return "\x1b[38;2;36;87;245m" + s + "\x1b[0m"
	}
	return "      ╭─────╮\n" +
		"     ╭╯     ╰╮\n" +
		"     │   " + post("╷") + "   │\n" +
		"     │   " + post("│") + "   │\n" +
		"     ╵   " + post("│") + "   ╵\n" +
		"         " + post("╵") + "\n"
}

// TopLevelUsage writes the top-level help text to w.
func (a *App) TopLevelUsage(w io.Writer) {
	// cliutil clears its colours under NO_COLOR or without a terminal.
	_, _ = fmt.Fprintf(w, `%s
%s

Usage:
  %s <command> [flags]

`, helpMark(cliutil.ColorReset != ""), a.Title, a.Bin)

	// Command listing by category.
	for _, group := range a.CommandsByCategory() {
		_, _ = fmt.Fprintf(w, "%s:\n", group.Category)
		for _, cmd := range group.Commands {
			_, _ = fmt.Fprintf(w, "  %-14s%s\n", cmd.Name, cmd.Desc)
		}
		_, _ = fmt.Fprintln(w)
	}
	if plugins := a.pluginList(); len(plugins) > 0 {
		_, _ = fmt.Fprintln(w, "Plugin Commands (run by the binary named; installed separately):")
		for _, p := range plugins {
			state := "not installed"
			if p.Installed {
				state = "installed"
			}
			_, _ = fmt.Fprintf(w, "  %-14s%s (%s, %s)\n", p.Name, p.Desc, p.Binary, state)
		}
		_, _ = fmt.Fprintln(w)
	}

	// Examples grouped explicitly so output does not drift as commands move.
	_, _ = fmt.Fprintln(w, "Examples:")
	for _, group := range a.ExampleGroups {
		printedAny := false
		for _, name := range group.Commands {
			cmd := a.Lookup(name)
			if cmd == nil || len(cmd.HelpExamples) == 0 {
				continue
			}
			if !printedAny {
				_, _ = fmt.Fprintf(w, "  %s:\n", group.Title)
				printedAny = true
			}
			for _, ex := range cmd.HelpExamples {
				_, _ = fmt.Fprintf(w, "    %s\n", ex.Command)
			}
		}
		if printedAny {
			_, _ = fmt.Fprintln(w)
		}
	}

	_, _ = fmt.Fprint(w, a.Footer)
}

// CommandUsage writes command-specific help text from the registry.
func (a *App) CommandUsage(w io.Writer, name string) bool {
	cmd := a.Lookup(name)
	if cmd == nil {
		return false
	}
	help := cliutil.CommandHelpDoc{}
	if cmd.HelpDoc != nil {
		help = cmd.HelpDoc()
	}

	_, _ = fmt.Fprintf(w, "nfltr %s — %s\n\n", cmd.Name, cmd.Desc)
	if help.UsageLine != "" {
		_, _ = fmt.Fprintln(w, "Usage:")
		_, _ = fmt.Fprintf(w, "  %s\n\n", help.UsageLine)
	}
	if len(help.SubCommands) == 0 {
		help.SubCommands = cmd.SubCommands
	}
	if len(help.SubCommands) > 0 {
		_, _ = fmt.Fprintln(w, "Commands:")
		for _, sub := range help.SubCommands {
			usage := sub.Usage
			if usage == "" {
				usage = sub.Name
			}
			if len(sub.Aliases) > 0 {
				_, _ = fmt.Fprintf(w, "  %-32s  %s (aliases: %s)\n", usage, sub.Desc, strings.Join(sub.Aliases, ", "))
				continue
			}
			_, _ = fmt.Fprintf(w, "  %-32s  %s\n", usage, sub.Desc)
		}
		_, _ = fmt.Fprintln(w)
	}
	for _, section := range help.Sections {
		_, _ = fmt.Fprintf(w, "%s:\n", section.Title)
		for _, line := range section.Lines {
			if line == "" {
				_, _ = fmt.Fprintln(w)
				continue
			}
			_, _ = fmt.Fprintf(w, "  %s\n", line)
		}
		_, _ = fmt.Fprintln(w)
	}
	if len(help.Examples) > 0 {
		_, _ = fmt.Fprintln(w, "Examples:")
		for _, line := range help.Examples {
			if line == "" {
				_, _ = fmt.Fprintln(w)
				continue
			}
			_, _ = fmt.Fprintf(w, "  %s\n", line)
		}
		_, _ = fmt.Fprintln(w)
	}
	for _, line := range help.Footer {
		_, _ = fmt.Fprintln(w, line)
	}
	if len(help.Footer) > 0 {
		_, _ = fmt.Fprintln(w)
	}
	return true
}

func (a *App) pluginList() []Plugin {
	if a.Plugins == nil {
		return nil
	}
	return a.Plugins()
}

// HelpHandler is the `help` command.
func (a *App) HelpHandler([]string) int {
	a.TopLevelUsage(os.Stderr)
	return 0
}
