// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapp

import (
	"strconv"
	"strings"

	"github.com/nfltr/nfltr/internal/platform/lazyregexp"
)

// The CLI reference (web/docs/cli.html's command sections and
// docs/reference/nfltr-cli.md) is generated per binary: the command tree and
// prose come from the binary's registry (with each CmdDef.Tree), the flags
// from each command's real --help, run in a private environment. Nothing about a
// flag is written by hand, so the reference cannot drift from the binary.
// TestDocsReferenceIsCurrent fails when the committed files are stale;
// `make docs-generate` rewrites them.

// DocFlag is one flag as the command's --help prints it.
type DocFlag struct {
	Name    string `json:"name"`
	Type    string `json:"type,omitempty"`    // value placeholder; empty for a bool
	Default string `json:"default,omitempty"` // empty when the default is the zero value
	Usage   string `json:"usage"`
}

// DocCommand is one command path, e.g. ["orch", "task", "list"].
type DocCommand struct {
	Path        []string  `json:"path"`
	Audience    Audience  `json:"audience"`
	Category    string    `json:"category"`
	Description string    `json:"description"`
	Usage       string    `json:"usage"`
	Example     string    `json:"example,omitempty"`
	Subcommands []string  `json:"subcommands,omitempty"`
	Flags       []DocFlag `json:"flags"`
	// FlagsListed reports whether --help printed a flag list; when it did
	// not, the command's flags cannot be verified.
	FlagsListed bool    `json:"flags_listed"`
	Guides      []Guide `json:"guides,omitempty"`
}

// DocTree is `nfltr docs generate --json`.
type DocTree struct {
	Title    string       `json:"title"`
	Commands []DocCommand `json:"commands"`
}

// Name is how a user types the command: `nfltr <path>` (nfltr runs
// the nfltr-orch plugin's commands through plugin dispatch).
func (c DocCommand) Name() string { return "nfltr " + strings.Join(c.Path, " ") }

// Anchor is the command's id in web/docs/cli.html.
func (c DocCommand) Anchor() string {
	return "nfltr-" + strings.Join(c.Path, "-")
}

// docsProbeDir is the directory help runs in; ids derived from it show as
// "<project dir>-<hash>".
const docsProbeDir = "nfltr-docs-project"

var (
	printDefaultsHeader = lazyregexp.New(`^  -([A-Za-z0-9][\w.-]*)(?: (.*?))?(?:\t(.*))?$`)
	// A per-directory id (e.g. the hub id) derived from the probe's working
	// directory, docsProbeDir.
	projectDirID = lazyregexp.New(docsProbeDir + `-[0-9a-f]{6,}`)
)

// ParsePrintDefaults parses flag.PrintDefaults output: a "  -name type"
// line (or "  -x\tusage" for one-letter names) followed by usage lines
// indented "    \t", the last ending in " (default X)" unless the default is
// the zero value.
func ParsePrintDefaults(help string) []DocFlag {
	var flags []DocFlag
	lines := strings.Split(help, "\n")
	for i := 0; i < len(lines); i++ {
		m := printDefaultsHeader.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		f := DocFlag{Name: m[1], Type: m[2]}
		usage := []string{}
		if m[3] != "" {
			usage = append(usage, m[3])
		}
		for i+1 < len(lines) && strings.HasPrefix(lines[i+1], "    \t") {
			i++
			usage = append(usage, strings.TrimPrefix(lines[i], "    \t"))
		}
		if len(usage) == 0 && m[3] == "" {
			continue // not a PrintDefaults entry
		}
		text := strings.Join(usage, " ")
		// PrintDefaults appends " (default X)"; the usage may itself say
		// "(default …)" earlier, so take the last one.
		if before, def, ok := strings.CutLast(text, " (default "); ok && strings.HasSuffix(def, ")") {
			f.Default = def[:len(def)-1]
			if uq, err := strconv.Unquote(f.Default); err == nil {
				f.Default = uq
			}
			text = before
		}
		f.Usage = strings.TrimSpace(text)
		flags = append(flags, f)
	}
	return flags
}

// HelpUsageLine finds "Usage: nfltr …" or "Usage:\n  nfltr …" in help.
func HelpUsageLine(help string) string {
	lines := strings.Split(help, "\n")
	for i, l := range lines {
		t := strings.TrimSpace(l)
		lower := strings.ToLower(t)
		if rest, ok := strings.CutPrefix(lower, "usage:"); ok {
			if rest = strings.TrimSpace(t[len("usage:"):]); strings.HasPrefix(rest, "nfltr ") {
				return rest
			}
			if i+1 < len(lines) {
				if next := strings.TrimSpace(lines[i+1]); strings.HasPrefix(next, "nfltr ") {
					return next
				}
			}
		}
	}
	return ""
}

// HelpExample returns the first line of help's Examples section that runs
// this command as written (no placeholders), without its aligned
// description or trailing comment.
func HelpExample(c *DocCommand, help string) string {
	inExamples := false
	for l := range strings.SplitSeq(help, "\n") {
		t := strings.TrimSpace(l)
		if t == "Examples:" {
			inExamples = true
			continue
		}
		if !inExamples || !strings.HasPrefix(t+" ", c.Name()+" ") || strings.ContainsAny(t, "[<") {
			continue
		}
		if i := strings.Index(t, "  "); i > 0 { // aligned description
			t = strings.TrimSpace(t[:i])
		}
		if i := strings.Index(t, " #"); i > 0 {
			t = strings.TrimSpace(t[:i])
		}
		return t
	}
	return ""
}
