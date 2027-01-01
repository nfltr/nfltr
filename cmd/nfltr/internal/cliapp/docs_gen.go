// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build nfltr_docsgen

package cliapp

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
	"github.com/nfltr/nfltr/docs/reference/siteurls"
)

// `nfltr docs generate` and the renderers it writes the reference with:
// only the -tags nfltr_docsgen build (make docs-generate, the tests'
// binary) has the docs command, so the released nfltr leaves them out.

// DocsCmd is the `docs` command.
func (a *App) DocsCmd(args []string) int {
	if len(args) == 0 {
		a.printDocsUsage(os.Stderr)
		return 1
	}
	switch args[0] {
	case cliutil.FlagHelp, cliutil.FlagHelpChar, cliutil.FlagHelpAlt:
		a.printDocsUsage(os.Stderr)
		return 0
	case "generate":
		return a.docsGenerateCmd(args[1:])
	case "flags":
		return a.docsFlagsCmd(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "%s docs: unknown subcommand %q\n", a.Bin, args[0])
		a.printDocsUsage(os.Stderr)
		return 1
	}
}

func (a *App) printDocsUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, "Usage: %s docs generate [--json] [--all] [--output PATH] [--write DIR | --check DIR]\n", a.Bin)
	_, _ = fmt.Fprintln(w, "  generate   Emit the CLI reference (markdown or JSON), or rewrite/check the committed reference files under DIR")
	if len(a.DocsFlags) > 0 {
		_, _ = fmt.Fprintln(w, "  flags      Print a flag set --help cannot show (flags the command's --help does not list)")
	}
}

func (a *App) docsGenerateCmd(args []string) int {
	fs := flag.NewFlagSet(a.Bin+" docs generate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	output := fs.String("output", "", "write the markdown or JSON reference to PATH (default: stdout)")
	asJSON := fs.Bool("json", false, "emit the command tree as JSON instead of markdown")
	all := fs.Bool("all", false, "include operator and hidden commands (the public reference never does)")
	write := fs.String("write", "", "rewrite the generated sections of "+a.Docs.HTMLPath+" and "+a.Docs.MDPath+" under this repository root")
	check := fs.String("check", "", "fail when the generated sections under this repository root are stale")
	if err := cliutil.ParseFlags(fs, args); err != nil {
		return 1
	}
	tree, err := a.BuildDocTree(*all)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s docs generate: %v\n", a.Bin, err)
		return 1
	}
	if *write != "" || *check != "" {
		return a.docsWriteOrCheck(tree, *write, *check)
	}
	var out io.Writer = os.Stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s docs generate: %v\n", a.Bin, err)
			return 1
		}
		defer func() { _ = f.Close() }()
		out = f
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(tree); err != nil {
			fmt.Fprintf(os.Stderr, "%s docs generate: %v\n", a.Bin, err)
			return 1
		}
		return 0
	}
	_, _ = io.WriteString(out, "# "+tree.Title+"\n\n"+RenderMarkdown(tree))
	return 0
}

// docsFlagsCmd prints, in --help's format, a flag set whose command's
// --help shows something else (the command's groups, say).
func (a *App) docsFlagsCmd(args []string) int {
	if len(args) == 1 {
		if printFlags, ok := a.DocsFlags[args[0]]; ok {
			printFlags(os.Stdout)
			return 0
		}
	}
	names := make([]string, 0, len(a.DocsFlags))
	for n := range a.DocsFlags {
		names = append(names, n)
	}
	slices.Sort(names)
	fmt.Fprintf(os.Stderr, "usage: %s docs flags <%s>\n", a.Bin, strings.Join(names, "|"))
	return 2
}

// docCommandPaths lists every command path the reference covers, in
// registry order, parents before children.
func (a *App) docCommandPaths(all bool) []DocCommand {
	var out []DocCommand
	for _, def := range a.Registry {
		if def.Audience != AudiencePublic && !all {
			continue
		}
		top := DocCommand{Path: []string{def.Name}, Audience: def.Audience, Category: string(def.Category), Description: def.Desc, Guides: def.Guides}
		if def.HelpDoc != nil {
			top.Usage = def.HelpDoc().UsageLine
		}
		var children []DocCommand
		if def.Tree != nil {
			children = treeDocPaths([]string{def.Name}, def.Tree())
		} else {
			subs := def.SubCommands
			if len(subs) == 0 && def.HelpDoc != nil {
				subs = def.HelpDoc().SubCommands
			}
			for _, sc := range subs {
				path := append([]string{def.Name}, strings.Fields(sc.Name)...)
				c := DocCommand{Path: path, Description: sc.Desc}
				if sc.Usage != "" {
					c.Usage = "nfltr " + def.Name + " " + sc.Usage
				}
				children = append(children, c)
			}
		}
		for _, c := range children {
			if len(c.Path) == 2 {
				top.Subcommands = append(top.Subcommands, c.Path[1])
			}
		}
		out = append(out, top)
		for _, c := range children {
			c.Audience = a.PathAudience(c.Path)
			if c.Audience != AudiencePublic && !all {
				continue
			}
			c.Category = top.Category
			out = append(out, c)
		}
	}
	return out
}

func treeDocPaths(parent []string, subs []CompSub) []DocCommand {
	var out []DocCommand
	for _, s := range subs {
		path := append(append([]string(nil), parent...), s.Name)
		c := DocCommand{Path: path, Description: s.Desc}
		for _, child := range s.Subs {
			c.Subcommands = append(c.Subcommands, child.Name)
		}
		out = append(out, c)
		out = append(out, treeDocPaths(path, s.Subs)...)
	}
	return out
}

// BuildDocTree runs every command path's --help in a private environment
// and fills in usage, flags and example.
func (a *App) BuildDocTree(all bool) (DocTree, error) {
	exe, err := os.Executable()
	if err != nil {
		return DocTree{}, err
	}
	sandbox, err := newHelpSandbox()
	if err != nil {
		return DocTree{}, err
	}
	defer sandbox.close()

	cmds := a.docCommandPaths(all)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i := range cmds {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			c := &cmds[i]
			args := append(append([]string(nil), c.Path...), "--help")
			if _, ok := a.DocsFlags[strings.Join(c.Path, " ")]; ok {
				args = []string{"docs", "flags", strings.Join(c.Path, " ")}
			}
			help := sandbox.run(exe, args)
			a.fillFromHelp(c, help)
		}()
	}
	wg.Wait()
	dropGroupFlagCopies(cmds)
	return DocTree{Title: a.Docs.Title, Commands: cmds}, nil
}

// helpSandbox is the private environment help runs in: its own HOME, no
// agent CLI or shell on PATH, an unreachable relay, no credentials.
//
// Defaults that come from the environment are the product defaults: no
// NFLTR_* variable is set. Outbound connections go to an unreachable proxy,
// so a --help that wrongly acts cannot reach a relay.
type helpSandbox struct {
	dir, home, tmp, project string
	env                     []string
	machineID               string
}

func newHelpSandbox() (*helpSandbox, error) {
	dir, err := os.MkdirTemp("", "nfltr-docs-")
	if err != nil {
		return nil, err
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	s := &helpSandbox{dir: dir, home: filepath.Join(dir, "home"), tmp: filepath.Join(dir, "tmp"),
		project: filepath.Join(dir, docsProbeDir), machineID: cliutil.DerivedAgentID()}
	for _, d := range []string{s.home, s.tmp, s.project, filepath.Join(dir, "empty-path")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	const blackhole = "http://127.0.0.1:1"
	s.env = []string{"HOME=" + s.home, "XDG_CONFIG_HOME=" + filepath.Join(s.home, ".config"), "TMPDIR=" + s.tmp,
		"PATH=" + filepath.Join(dir, "empty-path"), "NO_COLOR=1", "TERM=dumb",
		"HTTPS_PROXY=" + blackhole, "HTTP_PROXY=" + blackhole, "ALL_PROXY=" + blackhole, "NO_PROXY="}
	return s, nil
}

func (s *helpSandbox) close() { _ = os.RemoveAll(s.dir) }

func (s *helpSandbox) run(exe string, args []string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env, cmd.Dir, cmd.WaitDelay = s.env, s.project, 2*time.Second
	cmd.Stdin = strings.NewReader("") // a pipe, not /dev/null: stdio servers refuse /dev/null before parsing flags
	out, _ := cmd.CombinedOutput()
	text := string(out)
	// Values of this machine and this run are the reader's own.
	text = strings.ReplaceAll(text, s.project, ".")
	text = strings.ReplaceAll(text, s.home, "~")
	text = strings.ReplaceAll(text, s.tmp, "$TMPDIR")
	text = projectDirID.ReplaceAllString(text, "<project dir>-<hash>")
	if s.machineID != "" {
		text = strings.ReplaceAll(text, s.machineID, "<hostname>-<id>")
	}
	return text
}

// fillFromHelp completes c from its --help output.
func (a *App) fillFromHelp(c *DocCommand, help string) {
	c.Flags = ParsePrintDefaults(help)
	c.FlagsListed = len(c.Flags) > 0
	if c.Usage == "" && len(c.Subcommands) > 0 && !c.FlagsListed {
		c.Usage = c.Name() + " <command> [flags]"
	}
	if c.Usage == "" {
		c.Usage = HelpUsageLine(help)
	}
	if c.Usage == "" {
		c.Usage = c.Name()
		if c.FlagsListed {
			c.Usage += " [flags]"
		}
	}
	if !strings.HasPrefix(c.Usage, "nfltr ") {
		c.Usage = "nfltr " + c.Usage
	}
	c.Example = a.ReferenceExamples[strings.Join(c.Path, " ")]
	if c.Example == "" && len(c.Subcommands) == 0 {
		c.Example = HelpExample(c, help)
	}
}

// dropGroupFlagCopies clears a group's flag table when it repeats one of
// its subcommands' (`nfltr node --help` prints `node join`'s flags): the same
// names with the same words. `nfltr inbox --json` and `nfltr inbox grants
// --json` are two.
func dropGroupFlagCopies(cmds []DocCommand) {
	names := func(c DocCommand) string {
		var n []string
		for _, f := range c.Flags {
			n = append(n, f.Name, f.Usage)
		}
		return strings.Join(n, "\x00")
	}
	for i := range cmds {
		g := cmds[i]
		if len(g.Subcommands) == 0 || len(g.Flags) == 0 {
			continue
		}
		for _, child := range cmds {
			if len(child.Path) == len(g.Path)+1 && slices.Equal(child.Path[:len(g.Path)], g.Path) && names(child) == names(g) {
				cmds[i].Flags, cmds[i].FlagsListed = nil, false
				break
			}
		}
	}
}

// DocsCommandHelpDoc is the registry help of `docs`.
func (a *App) DocsCommandHelpDoc() cliutil.CommandHelpDoc {
	doc := cliutil.CommandHelpDoc{
		UsageLine: a.Bin + " docs generate [--json] [--all] [--output PATH] [--write DIR | --check DIR]",
		SubCommands: []cliutil.SubCmd{
			{Name: "generate", Usage: "generate [--json] [--all] [--output PATH] [--write DIR | --check DIR]", Desc: "Emit, rewrite or check the generated CLI reference"},
		},
		Examples: []string{
			a.Bin + " docs generate --write .",
			a.Bin + " docs generate --check .",
			a.Bin + " docs generate --json --all",
		},
	}
	for name := range a.DocsFlags {
		doc.SubCommands = append(doc.SubCommands, cliutil.SubCmd{Name: "flags", Usage: "flags " + name, Desc: "Print a flag set --help cannot show"})
	}
	return doc
}

// docsWriteOrCheck rewrites (write) or verifies (check) the generated
// regions of the committed reference files under a repository root.
func (a *App) docsWriteOrCheck(tree DocTree, write, check string) int {
	root, rewrite := write, true
	if check != "" {
		root, rewrite = check, false
	}
	files := []struct {
		path    string
		regions [][3]string // begin, end, content
	}{
		{a.Docs.HTMLPath, [][3]string{
			{a.Docs.SidebarBegin, a.Docs.SidebarEnd, a.Docs.RenderSidebarHTML(tree)},
			{a.Docs.Begin, a.Docs.End, a.Docs.RenderHTML(tree)},
		}},
		{a.Docs.MDPath, [][3]string{{a.Docs.Begin, a.Docs.End, RenderMarkdown(tree)}}},
	}
	stale := false
	for _, f := range files {
		path := filepath.Join(root, f.path)
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s docs generate: %v\n", a.Bin, err)
			return 1
		}
		text := string(raw)
		for _, r := range f.regions {
			if text, err = ReplaceGeneratedRegion(text, r[0], r[1], r[2]); err != nil {
				fmt.Fprintf(os.Stderr, "%s docs generate: %s: %v\n", a.Bin, f.path, err)
				return 1
			}
		}
		if text == string(raw) {
			continue
		}
		if !rewrite {
			fmt.Fprintf(os.Stderr, "%s is stale: run `make docs-generate` and commit the result\n", f.path)
			stale = true
			continue
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "%s docs generate: %v\n", a.Bin, err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", f.path)
	}
	if stale {
		return 1
	}
	return 0
}

// docsTopLevel groups the tree by top-level command, in tree order.
func docsTopLevel(tree DocTree) [][]DocCommand {
	var groups [][]DocCommand
	for _, c := range tree.Commands {
		if len(c.Path) == 1 {
			groups = append(groups, []DocCommand{c})
			continue
		}
		if n := len(groups); n > 0 {
			groups[n-1] = append(groups[n-1], c)
		}
	}
	return groups
}

// RenderSidebarHTML is the sidebar region of the public page: a section
// per category, or one labelled SidebarLabel.
func (d DocsFiles) RenderSidebarHTML(tree DocTree) string {
	var b strings.Builder
	cat := ""
	for _, g := range docsTopLevel(tree) {
		c := g[0]
		if d.SidebarLabel != "" {
			c.Category = d.SidebarLabel
		}
		if c.Category != cat {
			if cat != "" {
				b.WriteString("      </ul>\n    </div>\n")
			}
			cat = c.Category
			fmt.Fprintf(&b, "    <div class=\"sidebar-section\">\n      <div class=\"sidebar-label\">%s</div>\n      <ul>\n", html.EscapeString(cat))
		}
		fmt.Fprintf(&b, "        <li><a href=\"#%s\">%s</a></li>\n", c.Anchor(), html.EscapeString(c.Name()))
	}
	if cat != "" {
		b.WriteString("      </ul>\n    </div>\n")
	}
	b.WriteString("    ")
	return b.String()
}

// RenderHTML is the reference region of the public page.
func (d DocsFiles) RenderHTML(tree DocTree) string {
	var b strings.Builder
	fmt.Fprintf(&b, "    <h2 id=\"%s\">%s</h2>\n", d.HeadingID, html.EscapeString(d.Heading))
	fmt.Fprintf(&b, "    <p>%s</p>\n", d.Intro)
	for _, g := range docsTopLevel(tree) {
		for i, c := range g {
			tag := "h4"
			if i == 0 {
				tag = "h3"
			}
			fmt.Fprintf(&b, "\n    <%s id=\"%s\">%s</%s>\n", tag, c.Anchor(), html.EscapeString(c.Name()), tag)
			fmt.Fprintf(&b, "    <p>%s</p>\n", html.EscapeString(c.Description))
			fmt.Fprintf(&b, "    <pre><code>%s</code></pre>\n", html.EscapeString(c.Usage))
			if len(c.Guides) > 0 {
				var links []string
				for _, gd := range c.Guides {
					links = append(links, fmt.Sprintf("<a href=\"%s\">%s</a>", gd.URL, html.EscapeString(gd.Title)))
				}
				fmt.Fprintf(&b, "    <p>Tutorials: %s</p>\n", strings.Join(links, " · "))
			}
			if len(c.Subcommands) > 0 {
				b.WriteString("    <table>\n      <tr><th>Command</th><th>Description</th></tr>\n")
				for _, s := range docsChildren(tree, c) {
					fmt.Fprintf(&b, "      <tr><td><a href=\"#%s\"><code>%s</code></a></td><td>%s</td></tr>\n", s.Anchor(), html.EscapeString(s.Name()), html.EscapeString(s.Description))
				}
				b.WriteString("    </table>\n")
			}
			if len(c.Flags) > 0 {
				b.WriteString("    <table>\n      <tr><th>Flag</th><th>Default</th><th>Description</th></tr>\n")
				for _, f := range c.Flags {
					def := "&mdash;"
					if f.Default != "" {
						def = "<code>" + html.EscapeString(f.Default) + "</code>"
					}
					fmt.Fprintf(&b, "      <tr><td><code>%s</code></td><td>%s</td><td>%s</td></tr>\n", html.EscapeString(docFlagSpelling(f)), def, html.EscapeString(f.Usage))
				}
				b.WriteString("    </table>\n")
			}
			if c.Example != "" {
				fmt.Fprintf(&b, "    <p>Example:</p>\n    <pre><code>%s</code></pre>\n", html.EscapeString(c.Example))
			}
		}
		b.WriteString("    <hr>\n")
	}
	b.WriteString("    ")
	return b.String()
}

// RenderMarkdown is the markdown reference.
func RenderMarkdown(tree DocTree) string {
	var b strings.Builder
	for _, g := range docsTopLevel(tree) {
		for i, c := range g {
			level := "###"
			if i == 0 {
				level = "##"
			}
			fmt.Fprintf(&b, "%s `%s`\n\n%s\n\n```\n%s\n```\n\n", level, c.Name(), c.Description, c.Usage)
			if len(c.Guides) > 0 {
				var links []string
				for _, gd := range c.Guides {
					links = append(links, fmt.Sprintf("[%s](%s)", gd.Title, siteurls.URL(gd.URL)))
				}
				fmt.Fprintf(&b, "Tutorials: %s\n\n", strings.Join(links, " · "))
			}
			if len(c.Subcommands) > 0 {
				b.WriteString("| Command | Description |\n|---|---|\n")
				for _, s := range docsChildren(tree, c) {
					fmt.Fprintf(&b, "| `%s` | %s |\n", s.Name(), mdCell(s.Description))
				}
				b.WriteString("\n")
			}
			if len(c.Flags) > 0 {
				b.WriteString("| Flag | Default | Description |\n|---|---|---|\n")
				for _, f := range c.Flags {
					def := "—"
					if f.Default != "" {
						def = "`" + f.Default + "`"
					}
					fmt.Fprintf(&b, "| `%s` | %s | %s |\n", docFlagSpelling(f), mdCell(def), mdCell(f.Usage))
				}
				b.WriteString("\n")
			}
			if c.Example != "" {
				fmt.Fprintf(&b, "Example:\n\n```bash\n%s\n```\n\n", c.Example)
			}
		}
	}
	return b.String()
}

// docsChildren returns c's direct subcommands in tree order.
func docsChildren(tree DocTree, c DocCommand) []DocCommand {
	var out []DocCommand
	prefix := strings.Join(c.Path, " ") + " "
	for _, s := range tree.Commands {
		if len(s.Path) == len(c.Path)+1 && strings.HasPrefix(strings.Join(s.Path, " ")+" ", prefix) {
			out = append(out, s)
		}
	}
	return out
}

func docFlagSpelling(f DocFlag) string {
	if f.Type == "" {
		return "--" + f.Name
	}
	return "--" + f.Name + " " + f.Type
}

// mdCell escapes a markdown table cell.
// allow:wrapper
func mdCell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ")
}
