// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package doccheck

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/docs/reference"
)

func TestShellWords(t *testing.T) {
	got := shellWords(`FOO=1 nfltr jobs "fix it" --x=1 | grep -v 'a b' && eval "$(nfltr completion bash)"`)
	var texts []string
	for _, w := range got {
		texts = append(texts, w.text)
	}
	want := []string{"FOO=1", "nfltr", "jobs", "fix it", "--x=1", "|", "grep", "-v", "a b", "&", "&", "eval", "$(nfltr completion bash)"}
	if !slices.Equal(texts, want) {
		t.Fatalf("shellWords = %q, want %q", texts, want)
	}
}

// The checker must reject the classes of doc bug it exists for.
func TestDocsCheckerRejects(t *testing.T) {
	tree := []Command{
		{Path: []string{"jobs"}, Subcommands: []string{"task"}, FlagsListed: true, Flags: []Flag{{Name: "max-agents"}}},
		{Path: []string{"jobs", "task"}, Subcommands: []string{"list"}},
		{Path: []string{"jobs", "task", "list"}, FlagsListed: true, Flags: []Flag{{Name: "active"}, {Name: "limit", Default: "50"}}},
		{Path: []string{"notify"}, Subcommands: []string{"send"}},
		{Path: []string{"notify", "send"}, FlagsListed: true, Flags: []Flag{{Name: "timeout"}}},
	}
	for _, tc := range []struct{ doc, want string }{
		{"<pre><code>nfltr pricing</code></pre>", "unknown command `nfltr pricing`"},
		{"<pre><code>nfltr jobs task dispatch --task x</code></pre>", "unknown subcommand `nfltr jobs task dispatch`"},
		{"<pre><code>nfltr notify work-laptop \"Done!\"</code></pre>", "unknown subcommand `nfltr notify work-laptop`"},
		{"<pre><code>$ nfltr jobs task list --bogus\noutput --bogus</code></pre>", "unknown flag --bogus"},
		{"<h3>nfltr jobs task list</h3><table><tr><th>Flag</th><th>Default</th></tr><tr><td><code>--limit</code></td><td>10</td></tr></table>", "default is \"10\""},
		{"<p><code>nfltr jobs task list --nope</code></p>", "unknown flag --nope"},
	} {
		c := New(tree, nil)
		c.File("x.html", tc.doc)
		if len(c.Problems) != 1 || !strings.Contains(c.Problems[0], tc.want) {
			t.Errorf("%s: problems %q, want one containing %q", tc.doc, c.Problems, tc.want)
		}
	}
	// products.yaml: a quick-start snippet is a code block (line of its
	// text), text fields' inline code is checked, a data lang is not.
	c := New(tree, nil)
	c.File("products.yaml", "site:\n  intro:\n    - \"Run `nfltr jobs task list --gone`.\"\nproducts:\n  - quickstart:\n      lang: bash\n      code: |\n        nfltr jobs --max-agents 2\n        nfltr jobs task list --bad\n  - quickstart:\n      lang: yaml\n      code: \"nfltr pricing\"\n")
	if want := []string{"products.yaml:3: ", "products.yaml:9: "}; len(c.Problems) != 2 || !strings.HasPrefix(c.Problems[0], want[0]) || !strings.HasPrefix(c.Problems[1], want[1]) || !strings.Contains(c.Problems[1], "--bad") {
		t.Errorf("products.yaml problems %q, want --gone at line 3 and --bad at line 9", c.Problems)
	}
	// Inline code wrapped over two lines is one command, reported once.
	c = New(tree, nil)
	c.File("wrapped.md", "Run `nfltr jobs\npricing` or `nfltr jobs task\nlist --active`, then `nfltr notify send`\nand `nfltr notify\nsend`.\n")
	if len(c.Problems) != 1 || !strings.HasPrefix(c.Problems[0], "wrapped.md:1: ") || !strings.Contains(c.Problems[0], "nfltr jobs pricing") {
		t.Errorf("wrapped.md problems %q, want nfltr jobs pricing at line 1 only", c.Problems)
	}
	c = New(tree, nil)
	c.File("ok.html", "<pre><code>nfltr jobs --max-agents 2 \"fix the test\"\nclaude mcp add nfltr -- nfltr jobs task list --active --limit=5\n# nfltr pricing is a comment</code></pre>\n<!-- nfltr-doccheck: skip retired -->\n<pre><code>nfltr pricing</code></pre>")
	if len(c.Problems) != 0 {
		t.Errorf("valid doc flagged: %q", c.Problems)
	}
}

// Targets: a dial-shaped argument of a target command is parsed; paths,
// listen addresses and the child's argv are not.
func TestDocsCheckerTargets(t *testing.T) {
	c := New([]Command{{Path: []string{"cp"}, FlagsListed: true, Flags: []Flag{{Name: "listen"}}}}, nil)
	c.Targets = map[string]func(string) error{"cp": func(s string) error {
		if s != "home/inbox" {
			return errors.New("refused")
		}
		return nil
	}}
	c.File("x.md", "```\nnfltr cp build/ ./a/b ~/x.addr --listen unix:/run/x.sock home/inbox -- inbox@ops\nnfltr cp f laptop.laptop/inbox\nnfltr cp f inbox@ops\nnfltr cp f m-abc:home/pg https://x/y\n```\n")
	if len(c.Problems) != 3 || !strings.Contains(c.Problems[0], `"laptop.laptop/inbox"`) || !strings.Contains(c.Problems[1], `"inbox@ops"`) || !strings.Contains(c.Problems[2], `"m-abc:home/pg"`) {
		t.Errorf("problems %q, want laptop.laptop/inbox, inbox@ops and m-abc:home/pg refused", c.Problems)
	}
}

// A command with subcommands that also takes a target: the target passes, a
// misspelt subcommand does not, and no other command gets the exception.
func TestDocsCheckerTargetOrSubcommand(t *testing.T) {
	t.Parallel()
	c := New([]Command{{Path: []string{"ssh"}, Subcommands: []string{"add"}}, {Path: []string{"ssh", "add"}}, {Path: []string{"jobs"}, Subcommands: []string{"task"}}}, nil)
	c.File("x.md", "```\nnfltr ssh admin@web-1/ssh -- uptime\nnfltr ssh add web web-1/ssh\nnfltr ssh ad web web-1/ssh\nnfltr jobs web-1/ssh\n```\n")
	if len(c.Problems) != 2 || !strings.Contains(c.Problems[0], "unknown subcommand `nfltr ssh ad`") || !strings.Contains(c.Problems[1], "unknown subcommand `nfltr jobs web-1/ssh`") {
		t.Errorf("problems %q, want nfltr ssh ad and nfltr jobs web-1/ssh refused", c.Problems)
	}
}

// FromReference: subcommands are the commands one word below, plugins are
// another binary's.
func TestFromReference(t *testing.T) {
	c, err := FromReference([]byte(`{"commands":[{"command":"jobs"},{"command":"jobs task","flags_listed":true,"flags":[{"name":"limit","default":"50"}]}],"plugins":["relay"]}`))
	if err != nil {
		t.Fatal(err)
	}
	c.File("x.md", "```\nnfltr jobs nope\nnfltr jobs task --limit 5 --bad\nnfltr relay serve --anything\n```\n")
	if len(c.Problems) != 2 || !strings.Contains(c.Problems[0], "unknown subcommand `nfltr jobs nope` (has: task)") || !strings.Contains(c.Problems[1], "unknown flag --bad") {
		t.Errorf("problems %q", c.Problems)
	}
	if _, err := FromReference([]byte("{")); err == nil {
		t.Error("bad JSON accepted")
	}
}

// The real reference parses and names nfltr's commands.
func TestFromReferenceReal(t *testing.T) {
	c, err := FromReference(reference.CLICommands)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.byPath) < 50 || len(c.foreign) == 0 {
		t.Fatalf("%d commands, %d plugins", len(c.byPath), len(c.foreign))
	}
}

// A numeric performance claim in prose must cite its evidence in the same
// paragraph; a configured limit, a code block and a cited claim pass.
func TestDocsCheckerClaims(t *testing.T) {
	for _, tc := range []struct {
		name, doc string
		bad       bool
	}{
		{"x.html", "<p>The link moves 2,900 MB/s.</p>", true},
		{"x.html", "<ul><li>p99 is 3.1 ms on loopback</li></ul>", true},
		{"x.md", "nfltr is\n5 times faster here.\n\nOther text.", true},
		{"x.yaml", "site:\n  intro: \"6.0 Gbit/s direct\"\n", true},
		{"x.html", `<p>The link moves 2,900 MB/s (<a href="https://github.com/nfltr/link/blob/main/docs/performance.md">evidence</a>).</p>`, false},
		{"x.md", "It sends 6.0 Gbit/s\n(BenchmarkSend, `make bench-send`).", false},
		{"x.html", "<p>The relay limits each agent to 1000 requests per second.</p>", false},
		{"x.html", "<pre><code>BenchmarkX 900 MB/s</code></pre><p>Fine.</p>", false},
		{"x.md", "```\n900 MB/s\n```\n", false},
		{"x.html", "<!-- nfltr-claim: evidence ~/x/run.txt --><p>900 MB/s</p>", true},
		{"x.html", "<p>900 MB/s <!-- nfltr-claim: evidence ~/x/run.txt --></p>", false},
	} {
		c := New(nil, nil)
		c.File(tc.name, tc.doc)
		if got := len(c.Problems) > 0; got != tc.bad || tc.bad && !strings.Contains(c.Problems[0], "performance claim") {
			t.Errorf("%s %q: problems %q, want flagged=%v", tc.name, tc.doc, c.Problems, tc.bad)
		}
	}
}

// A revocation list is honoured up to its life (24 hours) while the relay
// withholds a newer one: a sentence naming it with "an hour" states the
// old bound (review 2.1).
func TestDocsCheckerRevocationBound(t *testing.T) {
	for _, tc := range []struct {
		name, doc string
		bad       bool
	}{
		{"x.md", "It cannot hide a revocation for longer than an hour, or read a session.", true},
		{"x.html", "<p>If nothing serves the issuer for more than an hour, its revocation list lapses.</p>", true},
		{"x.yaml", "site:\n  intro: \"a CRL past an hour admits no one\"\n", true},
		{"x.md", "A token lasts an hour. The revocation list lasts 24 hours.", false},
		{"x.md", "The issuer signs the revocation list every hour.", false},
		{"x.md", "| a | the CRL expired: renew it |\n| b | a token lasts an hour |\n", false},
		{"x.md", "| a | the CRL expired (nothing served the issuer for an hour) |\n", true},
	} {
		c := New(nil, nil)
		c.File(tc.name, tc.doc)
		if got := len(c.Problems) > 0; got != tc.bad || tc.bad && !strings.Contains(c.Problems[0], "revocation") {
			t.Errorf("%s %q: problems %q, want flagged=%v", tc.name, tc.doc, c.Problems, tc.bad)
		}
	}
}
