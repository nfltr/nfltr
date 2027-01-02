// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pagesrc

import (
	"errors"
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func testFS(files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for name, data := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(data)}
	}
	return fsys
}

const seriesYAML = "- name: Two parts\n  posts: [one, two]\n"

func TestRenderPost(t *testing.T) {
	fsys := testFS(map[string]string{
		SeriesFile:    seriesYAML,
		"blog/one.md": "---\ntitle: Part one\ndescription: The first.\ndate: 2026-10-01\nseries: Two parts\n---\n",
		"blog/two.md": "---\ntitle: Part two & more\ndescription: \"The second: \\\"quoted\\\".\"\nog_description: Shorter.\ndate: 2026-10-02\nseries: Two parts\nscripts: [/docs/blog.js]\n---\n" +
			"Intro with `a <b>` and **bold**.\n\n## Setup {#setup}\n\n```evidence\nTitle: Evidence: the *run*\nSetup: One host.\nNumbers: 1.88× faster,\n  on `make x`.\nReproduce: `make x`\nLimits: One run.\n```\n\n" +
			"## Is it for you? {#fit}\n\n**Not ready for** big runs.\n",
	})
	page, err := Render(fsys, "blog/two.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<title>Part two &amp; more | NFLTR Blog</title>",
		`<meta name="description" content="The second: &#34;quoted&#34;.">`,
		`<meta property="og:description" content="Shorter.">`,
		`<link rel="canonical" href="https://nfltr.xyz/blog/two">`,
		`<meta property="article:published_time" content="2026-10-02">`,
		`<time datetime="2026-10-02">October 2, 2026</time>`,
		`<p class="series-title">Series: Two parts, part 2 of 2</p>`,
		`<li><a href="/blog/one">Part one</a></li>`,
		`<li aria-current="page">Part two &amp; more</li>`,
		"<p>Intro with <code>a &lt;b&gt;</code> and <strong>bold</strong>.</p>",
		`<h2 id="setup">Setup</h2>`,
		`<div class="evidence" role="group" aria-label="Evidence: the run">`,
		`<p class="evidence-title">Evidence: the <em>run</em></p>`,
		"<dt>Numbers</dt><dd>1.88× faster, on <code>make x</code>.</dd>",
		`<h2 id="fit">Is it for you?</h2>`,
		`<script src="/docs/blog.js"></script>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q:\n%s", want, page)
		}
	}
}

func TestRenderGuideFences(t *testing.T) {
	fsys := testFS(map[string]string{
		"docs/guides/g.md": "---\ntitle: A Guide\nhead_title: A Guide — NFLTR Tutorial\ndescription: D.\nsection: Tutorials\nlead: Show `it`.\n---\n\n***\n\n" +
			"```bash {run interrupt expect='\"runs\":\\d+' bg=\"Share URL +http\"}\n$ curl -s \"$URL\" > out\n```\n\n```\nplain\n```\n",
	})
	page, err := Render(fsys, "docs/guides/g.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<title>A Guide — NFLTR Tutorial</title>",
		`<a href="/docs/">Docs</a><span>›</span>Tutorials</div>`,
		`<p class="page-desc">Show <code>it</code>.</p>`,
		"<hr>",
		`<pre data-nfltr-run data-nfltr-interrupt data-nfltr-expect="&quot;runs&quot;:\d+" data-nfltr-bg="Share URL +http"><code class="language-bash">$ curl -s "$URL" &gt; out</code></pre>`,
		"<pre><code>plain</code></pre>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q:\n%s", want, page)
		}
	}
	if strings.Contains(page, "og:") {
		t.Error("a guide without og_type has Open Graph tags")
	}
}

func TestRenderRefusesBadSources(t *testing.T) {
	post := "---\ntitle: T\ndescription: D\ndate: 2026-10-01\nseries: Two parts\n---\n"
	for name, files := range map[string]map[string]string{
		"no front matter":     {"blog/one.md": "# T\n"},
		"unknown field":       {"blog/one.md": "---\ntitel: T\n---\n"},
		"post without series": {"blog/one.md": "---\ntitle: T\ndescription: D\ndate: 2026-10-01\n---\n"},
		"series not listing":  {SeriesFile: "- name: Two parts\n  posts: [two]\n", "blog/one.md": post, "blog/two.md": post},
		"guide without title": {"docs/guides/one.md": "---\ndescription: D\n---\n"},
		"bad fence attribute": {"docs/guides/one.md": "---\ntitle: T\nhead_title: T\ndescription: D\nsection: S\n---\n```bash {run expect=^503}\nx\n```\n"},
		"evidence sans title": {"docs/guides/one.md": "---\ntitle: T\nhead_title: T\ndescription: D\nsection: S\n---\n```evidence\nSetup: x\n```\n"},
	} {
		fsys := testFS(files)
		name0 := "blog/one.md"
		if _, ok := files[name0]; !ok {
			name0 = "docs/guides/one.md"
		}
		if _, err := Render(fsys, name0); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
}

func TestIsSource(t *testing.T) {
	for name, want := range map[string]bool{"docs/guides/x.md": true, "blog/x.md": true, "blog/x.html": false, "site/x.md": false, "x.md": false} {
		if IsSource(name) != want {
			t.Errorf("IsSource(%q) = %v", name, !want)
		}
	}
	if HTMLName("blog/x.md") != "blog/x.html" {
		t.Error("HTMLName")
	}
}

func TestRenderTable(t *testing.T) {
	fsys := testFS(map[string]string{
		SeriesFile: "- name: S\n  posts: [t]\n",
		"blog/t.md": "---\ntitle: T\ndescription: D.\ndate: 2026-10-01\nseries: S\n---\n" +
			"| Name | Rate |\n|---|---:|\n| link | 8.2 GiB/s |\n",
	})
	page, err := Render(fsys, "blog/t.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<table>", "<th>Name</th>", `<td style="text-align:right">8.2 GiB/s</td>`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q:\n%s", want, page)
		}
	}
}

// Every shipped page source renders its Markdown: no table, link or
// emphasis left as literal text outside code.
func TestShippedSourcesLeaveNoRawMarkdown(t *testing.T) {
	webDir := WebFS("..")
	var srcs []string
	err := fs.WalkDir(webDir, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && IsSource(p) {
			srcs = append(srcs, p)
		}
		return err
	})
	if err != nil || len(srcs) == 0 {
		t.Fatalf("page sources: %v (%d)", err, len(srcs))
	}
	code := regexp.MustCompile(`(?s)<pre.*?</pre>|<code.*?</code>|<script.*?</script>`)
	for _, src := range srcs {
		page, err := Render(webDir, src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		text := code.ReplaceAllString(page, "")
		for _, raw := range []string{"<p>|", "\n|---", "](", "**"} {
			if i := strings.Index(text, raw); i >= 0 {
				t.Errorf("%s: raw Markdown %q left in the page: %q", src, raw, text[max(0, i-80):min(len(text), i+80)])
			}
		}
	}
}

// A ```mermaid fence is its diagram, inline, read from DiagramPath of its
// source, in a figure captioned by its accTitle, kept at 12/13 of its drawn
// width at least; a fence whose SVG is missing (new, or changed since the
// last make site-diagrams) fails the render.
func TestRenderMermaidFence(t *testing.T) {
	const src = "flowchart LR\n  accTitle: A & B\n  a --> b\n"
	body := "---\ntitle: G\nhead_title: G\ndescription: D.\nsection: Guides\n---\n```mermaid\n" + src + "```\n"
	if got := MermaidSources([]byte(body[strings.Index(body, "\n---\n")+5:])); len(got) != 1 || got[0] != src {
		t.Fatalf("MermaidSources = %q, want [%q]", got, src)
	}
	fsys := testFS(map[string]string{
		"docs/guides/g.md": body,
		DiagramPath(src):   `<svg id="d-1" style="max-width: 700px; background-color: transparent;" aria-labelledby="chart-title-d-1"><title id="chart-title-d-1">A</title><g><marker id="arrowhead"/><path marker-end="url(#arrowhead)"/><text>a</text></g></svg>` + "\n",
		"docs/guides/x.md": strings.Replace(body, "b\n", "c\n", 1),
	})
	page, err := Render(fsys, "docs/guides/g.md")
	if err != nil {
		t.Fatal(err)
	}
	if want := `<figure class="mmd"><div class="mmd-box" tabindex="0"><svg id="d-1" style="max-width: 700px; min-width: 646px; background-color: transparent;" aria-labelledby="chart-title-d-1"><title id="chart-title-d-1">A</title><g><marker id="d-1-arrowhead"/><path marker-end="url(#d-1-arrowhead)"/><text>a</text></g></svg></div><figcaption>A &amp; B</figcaption></figure>`; !strings.Contains(page, want) {
		t.Errorf("page lacks %s:\n%s", want, page)
	}
	if strings.Contains(page, "language-mermaid") {
		t.Error("the mermaid source shipped as a code block")
	}
	if _, err := Render(fsys, "docs/guides/x.md"); !errors.Is(err, ErrNoDiagram) {
		t.Errorf("a changed fence without its SVG: err = %v, want ErrNoDiagram", err)
	}
	if !strings.HasPrefix(DiagramPath(src), DiagramDir+"/") || DiagramPath(src) == DiagramPath(src+" ") {
		t.Errorf("DiagramPath(%q) = %s: want a path under %s/ that changes with the source", src, DiagramPath(src), DiagramDir)
	}
}
