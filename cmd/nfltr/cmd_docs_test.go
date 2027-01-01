// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliapp/cliapptest"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
)

// The committed reference (web/docs/cli.html's generated sections and
// docs/reference/nfltr-cli.md) must equal what `nfltr docs generate` renders from
// the binary; otherwise the reference has drifted from the CLI.
func TestDocsReferenceIsCurrent(t *testing.T) {
	bin := nfltrtestbin.Build(t)
	out, err := exec.Command(bin, "docs", "generate", "--check", filepath.Join("..", "..")).CombinedOutput()
	if err != nil {
		t.Fatalf("the generated CLI reference is stale; run `make docs-generate` and commit the result:\n%s", out)
	}
}

// The public reference covers every public command path, and no operator
// or hidden one; every public command without subcommands has an example;
// every tutorial link points at a page that exists.
func TestDocsReferenceCoversPublicCommands(t *testing.T) {
	tree := docTreeForTest(t)
	public := map[string]cliapp.DocCommand{}
	for _, c := range tree.Commands {
		key := strings.Join(c.Path, " ")
		if want := app.PathAudience(c.Path); c.Audience != want {
			t.Errorf("%s: audience %q, registry says %q", c.Name(), c.Audience, want)
		}
		for _, g := range c.Guides { // every audience: --all and cli-commands.json list them too
			if !cliapptest.PageExists(filepath.Join("..", "..", "web"), g.URL) {
				t.Errorf("%s links tutorial %s, which is no page under web/", c.Name(), g.URL)
			}
		}
		if c.Audience != audiencePublic {
			continue
		}
		public[key] = c
		if len(c.Subcommands) == 0 && c.Example == "" {
			t.Errorf("%s has no example: add one to referenceExamples (cmd_registry_examples.go) or to its --help Examples", c.Name())
		}
	}
	for _, def := range registry {
		_, listed := public[def.Name]
		if listed != (def.Audience == audiencePublic) {
			t.Errorf("command %q (audience %s): in public reference = %v", def.Name, def.Audience, listed)
		}
	}
	html, err := os.ReadFile(filepath.Join("..", "..", app.Docs.HTMLPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range tree.Commands {
		inPage := strings.Contains(string(html), `id="`+c.Anchor()+`"`)
		if inPage != (c.Audience == audiencePublic) {
			t.Errorf("%s (audience %s): section in %s = %v", c.Name(), c.Audience, app.Docs.HTMLPath, inPage)
		}
	}
}

// The public reference is SaaS-only: no developer ports, internal
// hostnames, key-file paths or repository links.
func TestDocsPublicReferenceIsSaaSOnly(t *testing.T) {
	for _, path := range []string{app.Docs.HTMLPath, app.Docs.MDPath} {
		raw, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"127.0.0.1:62439", "rpc-server:", ":9090", "/etc/rpcserver", "github.com/nfltr/nfltr", "cmd/nfltr", "internal/"} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s contains %q", path, bad)
			}
		}
	}
}

func TestParsePrintDefaults(t *testing.T) {
	help := strings.Join([]string{
		"Usage of nfltr x:",
		"  -api-key string",
		"    \tAPI key (default \"$NFLTR_API_KEY\")",
		"  -e2ee",
		"    \tencrypt end to end (default true)",
		"  -proxy-url url",
		"    \trelay HTTP url (default derived from --server)",
		"  -wait duration",
		"    \thow long to wait,",
		"    \tthen give up (default 1m0s)",
		"  -v\tverbose output",
		"  --not-a-print-defaults-line  hand-written",
		"",
	}, "\n")
	want := []cliapp.DocFlag{
		{Name: "api-key", Type: "string", Default: "$NFLTR_API_KEY", Usage: "API key"},
		{Name: "e2ee", Default: "true", Usage: "encrypt end to end"},
		{Name: "proxy-url", Type: "url", Default: "derived from --server", Usage: "relay HTTP url"},
		{Name: "wait", Type: "duration", Default: "1m0s", Usage: "how long to wait, then give up"},
		{Name: "v", Usage: "verbose output"},
	}
	if got := cliapp.ParsePrintDefaults(help); !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePrintDefaults:\n got %+v\nwant %+v", got, want)
	}
}

func TestHelpUsageAndExample(t *testing.T) {
	c := &cliapp.DocCommand{Path: []string{"tail"}}
	help := "Usage: nfltr tail [flags] <file>\n\nExamples:\n  nfltr tail <file>\n  nfltr tail /var/log/syslog     Stream syslog\n"
	if got := cliapp.HelpUsageLine(help); got != "nfltr tail [flags] <file>" {
		t.Errorf("usage = %q", got)
	}
	if got := cliapp.HelpExample(c, help); got != "nfltr tail /var/log/syslog" {
		t.Errorf("example = %q", got)
	}
	if got := cliapp.HelpUsageLine("nfltr a2a send — send\n\nUsage:\n  nfltr a2a send <target> [message] [flags]\n"); got != "nfltr a2a send <target> [message] [flags]" {
		t.Errorf("usage block = %q", got)
	}
}

func TestReplaceGeneratedRegion(t *testing.T) {
	got, err := cliapp.ReplaceGeneratedRegion("a\n<!-- B -->\nold\n<!-- E -->\nz", "<!-- B -->", "<!-- E -->", "new\n")
	if err != nil || got != "a\n<!-- B -->\nnew\n<!-- E -->\nz" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := cliapp.ReplaceGeneratedRegion("no markers", "<!-- B -->", "<!-- E -->", ""); err == nil {
		t.Fatal("missing markers must fail")
	}
}
