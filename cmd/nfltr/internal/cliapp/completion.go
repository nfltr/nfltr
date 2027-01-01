// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapp

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// CompSub is a subcommand node for recursive shell completion generation.
type CompSub struct {
	Name string    `json:"name"`
	Desc string    `json:"desc"`
	Subs []CompSub `json:"subs,omitempty"`
}

func CompSubNames(subs []CompSub) string {
	names := make([]string, 0, len(subs))
	for _, s := range subs {
		names = append(names, s.Name)
	}
	return strings.Join(names, " ")
}

// CompletionTree is the completion tree of this binary's own visible
// commands.
func (a *App) CompletionTree() []CompSub {
	out := make([]CompSub, 0, len(a.Registry))
	for _, c := range a.VisibleCommands() {
		node := CompSub{Name: c.Name, Desc: c.Desc}
		for _, sc := range c.SubCommands {
			if a.PathAudience([]string{c.Name, sc.Name}) == AudienceHidden {
				continue // hidden: kept for its live callers, not offered
			}
			node.Subs = append(node.Subs, CompSub{Name: sc.Name, Desc: sc.Desc})
		}
		if c.Tree != nil {
			node.Subs = c.Tree()
		}
		out = append(out, node)
	}
	return out
}

// CompletionTopLevel is CompletionTree plus the plugins' commands.
func (a *App) CompletionTopLevel() []CompSub {
	out := a.CompletionTree()
	for _, p := range a.pluginList() {
		out = append(out, CompSub{Name: p.Name, Desc: p.Desc})
	}
	return out
}

// CompletionNode is a command path with subcommands, e.g. ["orch",
// "fleet", "relay"], at any depth.
type CompletionNode struct {
	Path []string
	Subs []CompSub
}

// CompletionNodes lists every path in the tree that has subcommands,
// parents before children.
func CompletionNodes(top []CompSub) []CompletionNode {
	var out []CompletionNode
	var walk func(prefix []string, nodes []CompSub)
	walk = func(prefix []string, nodes []CompSub) {
		for _, n := range nodes {
			if len(n.Subs) == 0 {
				continue
			}
			path := append(append([]string(nil), prefix...), n.Name)
			out = append(out, CompletionNode{Path: path, Subs: n.Subs})
			walk(path, n.Subs)
		}
	}
	walk(nil, top)
	return out
}

// GenerateBashCompletion writes a bash completion script to w. It completes
// the subcommands of the words typed so far, at any depth.
func (a *App) GenerateBashCompletion(w io.Writer) {
	top := a.CompletionTopLevel()

	_, _ = fmt.Fprintf(w, `# nfltr bash completion — add to ~/.bashrc:
#   eval "$(nfltr completion bash)"
#
# Auto-generated from the command registry. Do not edit manually.

_nfltr() {
    local cur cmdpath i commands
    cur="${COMP_WORDS[COMP_CWORD]}"
    cmdpath=""
    for (( i=1; i<COMP_CWORD; i++ )); do
        cmdpath+="${cmdpath:+:}${COMP_WORDS[i]}"
    done

    commands="%s"

    case "${cmdpath}" in
        "")
            COMPREPLY=( $(compgen -W "${commands}" -- "${cur}") )
            ;;
`, CompSubNames(top))

	for _, n := range CompletionNodes(top) {
		_, _ = fmt.Fprintf(w, `        %s)
            COMPREPLY=( $(compgen -W "%s" -- "${cur}") )
            ;;
`, strings.Join(n.Path, ":"), CompSubNames(n.Subs))
	}

	_, _ = fmt.Fprint(w, `    esac

    return 0
}

complete -F _nfltr nfltr
`)
}

// GenerateZshCompletion writes a zsh completion script to w, completing
// subcommands at any depth like the bash script.
func (a *App) GenerateZshCompletion(w io.Writer) {
	top := a.CompletionTopLevel()
	nodes := CompletionNodes(top)

	_, _ = fmt.Fprint(w, `#compdef nfltr
# nfltr zsh completion — add to ~/.zshrc:
#   eval "$(nfltr completion zsh)"
#
# Auto-generated from the command registry. Do not edit manually.

`)
	_, _ = fmt.Fprint(w, `
_nfltr() {
    # Not "commands": that is zsh's special command-hash parameter.
    local -a nfltr_commands
    nfltr_commands=(
`)

	for _, cmd := range top {
		desc := strings.ReplaceAll(cmd.Desc, "'", "'\\''")
		_, _ = fmt.Fprintf(w, "        '%s:%s'\n", cmd.Name, desc)
	}

	_, _ = fmt.Fprint(w, `    )

`)

	for _, n := range nodes {
		writeZshArray(w, zshArrayName(n.Path...), n.Subs)
	}

	_, _ = fmt.Fprint(w, `    local cmdpath=${(j.:.)words[2,CURRENT-1]}
    case "${cmdpath}" in
        "") _describe -t commands 'nfltr command' nfltr_commands ;;
`)

	for _, n := range nodes {
		_, _ = fmt.Fprintf(w, "        %s) _describe -t %s '%s command' %s ;;\n",
			strings.Join(n.Path, ":"), strings.ReplaceAll(strings.Join(n.Path, "_"), "-", "_"),
			strings.Join(n.Path, " "), zshArrayName(n.Path...))
	}

	_, _ = fmt.Fprint(w, `    esac
}

_nfltr "$@"
`)
}

func zshArrayName(parts ...string) string {
	s := strings.Join(parts, "_")
	return strings.ReplaceAll(s, "-", "_") + "_commands"
}

func writeZshArray(w io.Writer, varName string, subs []CompSub) {
	_, _ = fmt.Fprintf(w, "    local -a %s\n", varName)
	_, _ = fmt.Fprintf(w, "    %s=(\n", varName)
	for _, sc := range subs {
		desc := strings.ReplaceAll(sc.Desc, "'", "'\\''")
		_, _ = fmt.Fprintf(w, "        '%s:%s'\n", sc.Name, desc)
	}
	_, _ = fmt.Fprint(w, "    )\n\n")
}

// CompletionCmd generates shell completion scripts for bash or zsh.
// Scripts are generated from the command registry.
func (a *App) CompletionCmd(args []string) int {
	if cliutil.WantsHelp(args) {
		a.CommandUsage(os.Stderr, "completion")
		return 0
	}
	if len(args) == 0 {
		a.CommandUsage(os.Stderr, "completion")
		return 1
	}

	switch args[0] {
	case "bash":
		a.GenerateBashCompletion(os.Stdout)
	case "zsh":
		a.GenerateZshCompletion(os.Stdout)
	default:
		cliutil.UnknownSubcommand(os.Stderr, "completion", args[0], []string{"bash", "zsh"})
		return 1
	}
	return 0
}

// CompletionCommandHelpDoc is the registry help of `completion`.
func CompletionCommandHelpDoc() cliutil.CommandHelpDoc {
	return cliutil.CommandHelpDoc{
		UsageLine: "nfltr completion <bash|zsh>",
		SubCommands: []cliutil.SubCmd{
			{Name: "bash", Usage: "bash", Desc: "Generate bash completion"},
			{Name: "zsh", Usage: "zsh", Desc: "Generate zsh completion"},
		},
		Examples: []string{
			`eval "$(nfltr completion bash)"`,
			`eval "$(nfltr completion zsh)"`,
		},
	}
}
