// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package doccheck is the static docs check (TestDocsExamples): every
// `nfltr` command in a code block or inline code of a page must name a real
// command path and only flags that command's real flag set has; a flag
// table under a command's heading must name real flags and, where it has a
// Default column, the real default. It checks against cli-commands.json
// (FromReference), so the operator's private repository checks its site, blog and
// products.yaml by the same rules as nfltr its docs.
package doccheck

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nfltr/nfltr/web/pagesrc"
)

// Command is one command path, e.g. ["pipe"], as the checker needs it.
type Command struct {
	Path        []string
	Subcommands []string
	// FlagsListed reports whether --help printed a flag list; when it did
	// not, the command's flags cannot be verified.
	FlagsListed bool
	Flags       []Flag
}

// Flag is one flag of a command; Default is empty for the zero value.
type Flag struct{ Name, Default string }

// Name is how a user types the command.
func (c Command) Name() string { return "nfltr " + strings.Join(c.Path, " ") }

// FromReference returns a checker of the commands of cli-commands.json
// (github.com/nfltr/nfltr/docs/reference CLICommands): a command's
// subcommands are the commands one word below it, and its plugins are
// foreign (another binary's check).
func FromReference(cliCommands []byte) (*Checker, error) {
	var doc struct {
		Commands []struct {
			Command     string `json:"command"`
			FlagsListed bool   `json:"flags_listed"`
			Flags       []Flag `json:"flags"`
		} `json:"commands"`
		Plugins []string `json:"plugins"`
	}
	if err := json.Unmarshal(cliCommands, &doc); err != nil {
		return nil, fmt.Errorf("cli-commands.json: %w", err)
	}
	var cmds []Command
	children := map[string][]string{}
	for _, c := range doc.Commands {
		path := strings.Fields(c.Command)
		cmds = append(cmds, Command{Path: path, FlagsListed: c.FlagsListed, Flags: c.Flags})
		if len(path) > 1 {
			parent := strings.Join(path[:len(path)-1], " ")
			children[parent] = append(children[parent], path[len(path)-1])
		}
	}
	for i := range cmds {
		cmds[i].Subcommands = children[strings.Join(cmds[i].Path, " ")]
	}
	return New(cmds, doc.Plugins), nil
}

// targetOrSubcommand are the commands that take a dial target or a
// subcommand (nfltr ssh web-1/ssh, nfltr ssh add): a word with a slash is the
// target, any other must be a subcommand.
var targetOrSubcommand = map[string]bool{"ssh": true}

// docsDataFences are code-block languages that hold data or config, not
// shell commands.
var docsDataFences = []string{"json", "go", "yaml", "yml", "ini", "toml", "text", "txt", "proto", "sql"}

// Checker checks the nfltr commands in docs against one binary's command
// tree. Commands whose first word another binary owns (foreign) are left to
// that binary's check.
type Checker struct {
	byPath  map[string]Command
	foreign map[string]bool
	// Commands counts the invocations checked; Problems are the failures,
	// file:line first.
	Commands int
	Problems []string
	// Targets, when set, checks dial targets: in an invocation of a
	// command it names ("pipe"), every argument shaped like a dial
	// name (dialShaped) must pass the command's parser.
	Targets map[string]func(string) error
}

// New returns a checker of cmds, skipping commands whose first word is in
// foreign.
func New(cmds []Command, foreign []string) *Checker {
	c := &Checker{byPath: map[string]Command{}, foreign: map[string]bool{}}
	for _, cmd := range cmds {
		c.byPath[strings.Join(cmd.Path, " ")] = cmd
	}
	for _, f := range foreign {
		if _, ok := c.byPath[f]; !ok {
			c.foreign[f] = true
		}
	}
	return c
}

func (c *Checker) fail(file string, line int, format string, args ...any) {
	c.Problems = append(c.Problems, fmt.Sprintf("%s:%d: %s", file, line, fmt.Sprintf(format, args...)))
}

var (
	docSkipFile    = regexp.MustCompile(`<!--\s*nfltr-doccheck:\s*skip-file\b`)
	docSkipBlock   = regexp.MustCompile(`<!--\s*nfltr-doccheck:\s*skip\b`)
	htmlPreBlock   = regexp.MustCompile(`(?s)<pre\b[^>]*>(.*?)</pre>`)
	htmlInline     = regexp.MustCompile(`(?s)<code\b[^>]*>(.*?)</code>`)
	mdInline       = regexp.MustCompile("`(nfltr [^`\n]+)`")
	mdInlineOpen   = regexp.MustCompile("`(nfltr(?: [^`]*)?)$") // wrapped: it closes on the next line
	mdInlineClose  = regexp.MustCompile("^([^`]+)`")
	htmlTag        = regexp.MustCompile(`<[^>]+>`)
	docCommandWord = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	docTableFlag   = regexp.MustCompile(`^--([A-Za-z0-9][\w-]*)`)
	htmlHeading    = regexp.MustCompile(`(?s)<h[1-6]\b[^>]*>(.*?)</h[1-6]>`)
	htmlRow        = regexp.MustCompile(`(?s)<tr\b[^>]*>(.*?)</tr>`)
	htmlCell       = regexp.MustCompile(`(?s)<t[dh]\b[^>]*>(.*?)</t[dh]>`)
)

// File checks one doc file (HTML, markdown or YAML) named name.
func (c *Checker) File(name, text string) {
	if docSkipFile.MatchString(text) {
		return
	}
	if strings.HasSuffix(name, ".yaml") {
		c.yamlFile(name, text)
		return
	}
	lineAt := func(offset int) int { return strings.Count(text[:offset], "\n") + 1 }
	skipped := func(offset int) bool {
		start := strings.LastIndex(text[:offset], "\n")
		prev := strings.LastIndex(text[:max(start, 0)], "\n")
		return start > 0 && docSkipBlock.MatchString(text[max(prev, 0):offset])
	}
	if strings.HasSuffix(name, ".html") {
		blocks := htmlPreBlock.FindAllStringSubmatchIndex(text, -1)
		for _, m := range blocks {
			if skipped(m[0]) {
				continue
			}
			c.block(name, lineAt(m[2]), htmlText(text[m[2]:m[3]]))
		}
		for _, m := range htmlInline.FindAllStringSubmatchIndex(text, -1) {
			if slices.ContainsFunc(blocks, func(b []int) bool { return m[0] >= b[0] && m[0] < b[1] }) {
				continue
			}
			if s := htmlText(text[m[2]:m[3]]); strings.HasPrefix(s, "nfltr ") && !strings.Contains(s, "\n") {
				c.command(name, lineAt(m[0]), s)
			}
		}
		c.htmlTables(name, text, lineAt)
		c.htmlClaims(name, text, lineAt)
		return
	}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		if fence, ok := strings.CutPrefix(strings.TrimSpace(lines[i]), "```"); ok {
			start := i + 1
			for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "```"); i++ {
			}
			if start >= 2 && docSkipBlock.MatchString(lines[start-2]) || slices.Contains(docsDataFences, strings.TrimSpace(fence)) {
				continue
			}
			c.block(name, start+1, strings.Join(lines[start:min(i, len(lines))], "\n"))
			continue
		}
		for _, m := range mdInline.FindAllStringSubmatch(lines[i], -1) {
			c.command(name, i+1, m[1])
		}
		if o := mdInlineOpen.FindStringSubmatch(lines[i]); o != nil && i+1 < len(lines) {
			if e := mdInlineClose.FindStringSubmatch(lines[i+1]); e != nil {
				c.command(name, i+1, strings.TrimSpace(o[1])+" "+strings.TrimSpace(e[1]))
			}
		}
	}
	c.mdTables(name, lines)
	c.mdClaims(name, lines)
}

// htmlText is the text of an HTML fragment: tags dropped, entities decoded.
// allow:wrapper
func htmlText(s string) string { return html.UnescapeString(htmlTag.ReplaceAllString(s, "")) }

// block checks the commands of a code block. A block with "$ " prompts is a
// transcript: only prompt lines are commands.
func (c *Checker) block(name string, line int, body string) {
	lines := strings.Split(body, "\n")
	prompted := slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(strings.TrimSpace(l), "$ ") })
	for i := 0; i < len(lines); i++ {
		at := line + i
		l := strings.TrimSpace(lines[i])
		if prompted {
			var ok bool
			if l, ok = strings.CutPrefix(l, "$ "); !ok {
				continue
			}
		}
		for strings.HasSuffix(l, `\`) && i+1 < len(lines) {
			i++
			l = strings.TrimSuffix(l, `\`) + " " + strings.TrimSpace(lines[i])
		}
		if strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}
		c.command(name, at, l)
	}
}

// command checks every nfltr invocation in one shell line.
func (c *Checker) command(name string, line int, text string) {
	words := shellWords(text)
	for i, w := range words {
		if w.quoted {
			if j := strings.Index(w.text, "nfltr "); j >= 0 && (j == 0 || strings.ContainsRune("=(", rune(w.text[j-1]))) {
				c.command(name, line, w.text[j:])
			}
			continue
		}
		if w.text != "nfltr" && !strings.HasSuffix(w.text, "/nfltr") {
			continue
		}
		if i > 0 && !docCommandStart(words[:i]) {
			continue
		}
		end := len(words)
		for k := i + 1; k < len(words); k++ {
			if words[k].sep {
				end = k
				break
			}
		}
		c.Commands++
		c.invocation(name, line, words[i+1:end])
	}
}

// docCommandStart reports whether a word after prev begins a command: the
// line start, a shell separator, `--` (a command's child argv), an env
// assignment, or a wrapper such as sudo or time.
func docCommandStart(prev []shellWord) bool {
	for _, p := range slices.Backward(prev) {
		switch {
		case p.sep || p.text == "--":
			return true
		case p.text == "sudo" || p.text == "time" || p.text == "exec" || strings.Contains(p.text, "=") && !strings.HasPrefix(p.text, "-"):
			continue
		default:
			return false
		}
	}
	return true
}

func (c *Checker) invocation(name string, line int, args []shellWord) {
	snippet := "nfltr " + joinWords(args)
	if len(args) == 0 || docPlaceholder(args[0].text) || strings.HasPrefix(args[0].text, "-") {
		return // bare `nfltr`, `nfltr <command>`, `nfltr --help`
	}
	if c.foreign[args[0].text] {
		return // another binary's command: its own check
	}
	var path []string
	n := 0
	for ; n < len(args); n++ {
		a := args[n]
		if a.quoted || strings.HasPrefix(a.text, "-") {
			break
		}
		if _, ok := c.byPath[strings.Join(append(path, a.text), " ")]; !ok {
			break
		}
		path = append(path, a.text)
	}
	if len(path) == 0 {
		if docCommandWord.MatchString(args[0].text) { // else prose or log output ("nfltr v1.2 starting", "nfltr orch: …")
			c.fail(name, line, "unknown command `nfltr %s` :: %s", args[0].text, snippet)
		}
		return
	}
	cmd := c.byPath[strings.Join(path, " ")]
	target := n < len(args) && targetOrSubcommand[strings.Join(path, " ")] && strings.Contains(args[n].text, "/")
	if n < len(args) && len(cmd.Subcommands) > 0 && !target && !args[n].quoted && !strings.HasPrefix(args[n].text, "-") && !docPlaceholder(args[n].text) {
		c.fail(name, line, "unknown subcommand `%s %s` (has: %s) :: %s", cmd.Name(), args[n].text, strings.Join(cmd.Subcommands, ", "), snippet)
		return
	}
	if parse := c.Targets[strings.Join(path, " ")]; parse != nil {
		for _, a := range args[n:] {
			if a.text == "--" {
				break // the child's argv (ssh's ssh arguments)
			}
			if dialShaped(a) {
				if err := parse(a.text); err != nil {
					c.fail(name, line, "target %q of `%s` is refused: %v :: %s", a.text, cmd.Name(), err, snippet)
				}
			}
		}
	}
	if !cmd.FlagsListed {
		return // --help printed no flag list (or failed): flags cannot be verified
	}
	for _, a := range args[n:] {
		if a.text == "--" {
			break
		}
		if a.quoted || !strings.HasPrefix(a.text, "-") || a.text == "-" || docPlaceholder(a.text) {
			continue
		}
		flagName, _, _ := strings.Cut(strings.TrimLeft(a.text, "-"), "=")
		if flagName == "" || flagName == "help" || flagName == "h" || !slices.ContainsFunc(cmd.Flags, func(f Flag) bool { return f.Name == flagName }) {
			if flagName != "help" && flagName != "h" && flagName != "" && !strings.ContainsAny(flagName, "<[.") && !isNumber(flagName) {
				c.fail(name, line, "unknown flag --%s for `%s` :: %s", flagName, cmd.Name(), snippet)
			}
		}
	}
}

// dialShaped: a word that reads as a dial name (home/db, admin@home/ssh,
// pg@db), not a flag, placeholder (an ssh %h too), path (./x, /x, ~/x,
// dir/), URL or unix: listen address.
func dialShaped(w shellWord) bool {
	s := w.text
	return !w.quoted && !strings.HasPrefix(s, "-") && !docPlaceholder(s) && strings.ContainsAny(s, "/@") &&
		!strings.ContainsAny(s[:1], "./~") && !strings.HasSuffix(s, "/") && !strings.Contains(s, ":/") && !strings.Contains(s, "%")
}

func docPlaceholder(s string) bool {
	return strings.HasPrefix(s, "<") || strings.HasPrefix(s, "[") || strings.HasPrefix(s, "$") || strings.HasPrefix(s, "{") || s == "..." || s == "…"
}

func isNumber(s string) bool { return strings.Trim(s, "0123456789.") == "" }

// htmlTables checks flag tables: a row whose first cell is `--flag` under a
// heading that names an nfltr command.
func (c *Checker) htmlTables(name, text string, lineAt func(int) int) {
	headings := htmlHeading.FindAllStringSubmatchIndex(text, -1)
	for _, tm := range regexp.MustCompile(`(?s)<table\b.*?</table>`).FindAllStringIndex(text, -1) {
		cmd, ok := c.headingCommand(headings, text, tm[0])
		if !ok {
			continue
		}
		defaultCol := -1
		for _, rm := range htmlRow.FindAllStringSubmatchIndex(text[tm[0]:tm[1]], -1) {
			var cells []string
			for _, cm := range htmlCell.FindAllStringSubmatch(text[tm[0]+rm[2]:tm[0]+rm[3]], -1) {
				cells = append(cells, strings.TrimSpace(htmlText(cm[1])))
			}
			if i := slices.Index(cells, "Default"); i >= 0 {
				defaultCol = i
				continue
			}
			c.flagRow(name, lineAt(tm[0]+rm[0]), cmd, cells, defaultCol)
		}
	}
}

func (c *Checker) headingCommand(headings [][]int, text string, at int) (Command, bool) {
	var last string
	for _, h := range headings {
		if h[0] > at {
			break
		}
		last = htmlText(text[h[2]:h[3]])
	}
	return c.headingPath(last)
}

// headingPath finds the longest command path a heading names ("nfltr orch
// hub", "nfltr node join flags").
func (c *Checker) headingPath(heading string) (Command, bool) {
	_, after, ok := strings.Cut(heading, "nfltr ")
	if !ok {
		return Command{}, false
	}
	var best Command
	var path []string
	for w := range strings.FieldsSeq(strings.Trim(after, "`")) {
		path = append(path, strings.Trim(w, "`"))
		cmd, ok := c.byPath[strings.Join(path, " ")]
		if !ok {
			break
		}
		best = cmd
	}
	return best, best.Path != nil
}

func (c *Checker) flagRow(name string, line int, cmd Command, cells []string, defaultCol int) {
	if len(cells) == 0 || !docTableFlag.MatchString(cells[0]) || !cmd.FlagsListed {
		return
	}
	flagName := docTableFlag.FindStringSubmatch(cells[0])[1]
	i := slices.IndexFunc(cmd.Flags, func(f Flag) bool { return f.Name == flagName })
	if i < 0 {
		c.fail(name, line, "flag table lists --%s, not a flag of `%s`", flagName, cmd.Name())
		return
	}
	if defaultCol > 0 && defaultCol < len(cells) && !docDefaultMatches(cells[defaultCol], cmd.Flags[i].Default) {
		c.fail(name, line, "`%s --%s` default is %q in the table, %q in --help", cmd.Name(), flagName, cells[defaultCol], cmd.Flags[i].Default)
	}
}

func docDefaultMatches(doc, real string) bool {
	doc = strings.Trim(strings.TrimSpace(doc), "`\"")
	switch doc {
	case "", "—", "-", "–", "(none)":
		return true
	}
	if doc == real || real == "" && (doc == "false" || doc == "0" || doc == `""`) {
		return true
	}
	a, errA := time.ParseDuration(doc)
	b, errB := time.ParseDuration(real)
	return errA == nil && errB == nil && a == b
}

func (c *Checker) mdTables(name string, lines []string) {
	var cmd Command
	var have bool
	defaultCol := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "#") {
			cmd, have = c.headingPath(l)
			defaultCol = -1
			continue
		}
		if !have || !strings.HasPrefix(strings.TrimSpace(l), "|") {
			continue
		}
		var cells []string
		for cell := range strings.SplitSeq(strings.Trim(strings.TrimSpace(l), "|"), "|") {
			cells = append(cells, strings.Trim(strings.TrimSpace(cell), "`"))
		}
		if j := slices.Index(cells, "Default"); j >= 0 {
			defaultCol = j
			continue
		}
		if strings.Trim(l, "|-: ") == "" {
			continue // header separator
		}
		c.flagRow(name, i+1, cmd, cells, defaultCol)
	}
}

// shellWord is one word of a shell line; sep marks a command separator.
type shellWord struct {
	text   string
	quoted bool
	sep    bool
}

func joinWords(ws []shellWord) string {
	var parts []string
	for _, w := range ws {
		parts = append(parts, w.text)
	}
	return strings.Join(parts, " ")
}

// shellWords splits a shell line into words, honouring quotes, and turns
// |, ||, &&, ;, &, (, ), $( and backticks into separator words.
func shellWords(s string) []shellWord {
	var out []shellWord
	var cur strings.Builder
	quoted, inWord := false, false
	flush := func() {
		if inWord {
			out = append(out, shellWord{text: cur.String(), quoted: quoted})
		}
		cur.Reset()
		quoted, inWord = false, false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\'' || ch == '"':
			j := strings.IndexByte(s[i+1:], ch)
			if j < 0 {
				j = len(s) - i - 1
			}
			cur.WriteString(s[i+1 : i+1+j])
			quoted, inWord = true, true
			i += j + 1
		case ch == '\\' && i+1 < len(s):
			cur.WriteByte(s[i+1])
			inWord = true
			i++
		case ch == ' ' || ch == '\t':
			flush()
		case ch == '#' && !inWord:
			flush()
			return out // comment
		case ch == '$' && i+1 < len(s) && s[i+1] == '(':
			flush()
			out = append(out, shellWord{text: "$(", sep: true})
			i++
		case strings.IndexByte("|&;()`", ch) >= 0:
			flush()
			out = append(out, shellWord{text: string(ch), sep: true})
		default:
			cur.WriteByte(ch)
			inWord = true
		}
	}
	flush()
	return out
}

// Repo checks every file under the repository root that patterns (globs)
// match. A page
// source (web/docs/guides/x.md, web/blog/x.md) is checked as the page it
// renders to, named x.md.html (its lines are the page's).
func (c *Checker) Repo(root string, patterns []string) error {
	for _, pattern := range patterns {
		paths, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			return err
		}
		for _, path := range paths {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if web, ok := strings.CutPrefix(rel, "web/"); ok && pagesrc.IsSource(web) {
				page, err := pagesrc.Render(os.DirFS(filepath.Join(root, "web")), web)
				if err != nil {
					return err
				}
				c.File(rel+".html", page)
				continue
			}
			c.File(rel, string(raw))
		}
	}
	return nil
}
