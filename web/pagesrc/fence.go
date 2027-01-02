// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package pagesrc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"regexp"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// fenceRenderer renders fenced code blocks. ```evidence is an evidence
// block; any other fence is <pre><code class="language-<lang>">, with its
// {...} attributes on the <pre> as data-nfltr-<name> (the runnable doc
// examples): ```bash {run interrupt expect="^503"}
// is <pre data-nfltr-run data-nfltr-interrupt data-nfltr-expect="^503">.
// ```mermaid is its diagram, the SVG at DiagramPath of its source read from
// fsys, inline (made by `make site-diagrams`, never at build time).
type fenceRenderer struct{ fsys fs.FS }

var (
	// fenceAttrRe is one {...} attribute: a name, optionally ="value" or
	// ='value' (verbatim, no escapes).
	fenceAttrRe = regexp.MustCompile(`^([a-z][a-z-]*)(?:="([^"]*)"|='([^']*)')?(?:\s+|$)`)
	attrEscaper = strings.NewReplacer(`&`, "&amp;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;")
	codeEscaper = strings.NewReplacer(`&`, "&amp;", `<`, "&lt;", `>`, "&gt;")
)

func (r fenceRenderer) RegisterFuncs(reg renderer.NodeRendererFuncRegisterer) {
	reg.Register(ast.KindFencedCodeBlock, r.renderFence)
}

// DiagramDir holds the diagrams of the ```mermaid fences under web/, one
// SVG per fence source, named by its hash; it never ships.
const DiagramDir = "diagrams"

// DiagramPath is where the SVG of the mermaid source src lives under web/:
// a changed source names another file, so an SVG cannot go stale unseen.
func DiagramPath(src string) string {
	sum := sha256.Sum256([]byte(src))
	return DiagramDir + "/" + hex.EncodeToString(sum[:8]) + ".svg"
}

// ErrNoDiagram: a ```mermaid fence whose SVG is missing (new or changed).
var ErrNoDiagram = errors.New("no SVG for this mermaid fence: run make site-diagrams")

var (
	accTitleRe = regexp.MustCompile(`(?m)^\s*accTitle:\s*(.+?)\s*$`)
	svgWidthRe = regexp.MustCompile(`^(<svg [^>]*style="max-width: )([0-9.]+)px;`)
	svgIDRe    = regexp.MustCompile(`^<svg id="([^"]+)"`)
	idAttrRe   = regexp.MustCompile(` id="([^"]+)"`)
)

// DiagramHTML is the diagram of the mermaid source src: its SVG (read from
// fsys at DiagramPath) in a <figure class="mmd">, captioned by the
// source's accTitle (the SVG's title and description stay its text
// alternative). The SVG keeps at least 12/13 of its drawn width (its 13 px
// labels no smaller than 12 px): a narrow screen scrolls the figure, never
// the page, instead of shrinking the text away.
func DiagramHTML(fsys fs.FS, src string) (string, error) {
	p := DiagramPath(src)
	svg, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%s: %w", p, ErrNoDiagram)
	}
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(svg))
	if m := svgWidthRe.FindStringSubmatch(s); m != nil {
		var w float64
		_, _ = fmt.Sscanf(m[2], "%g", &w)
		s = m[1] + m[2] + fmt.Sprintf("px; min-width: %dpx;", int(w*12/13)) + s[len(m[0]):]
	}
	s = scopeIDs(s)
	caption := ""
	if m := accTitleRe.FindStringSubmatch(src); m != nil {
		caption = "<figcaption>" + html.EscapeString(m[1]) + "</figcaption>"
	}
	return `<figure class="mmd"><div class="mmd-box" tabindex="0">` + s + "</div>" + caption + "</figure>\n", nil
}

// scopeIDs prefixes with the SVG's own id every id Mermaid leaves without it
// (a sequence diagram's arrowhead, actor0, ...) and the url(#..) and
// "#.." references to it, so two diagrams on one page keep their ids
// unique (TestBlogPostIDsAreUnique).
func scopeIDs(svg string) string {
	m := svgIDRe.FindStringSubmatch(svg)
	if m == nil {
		return svg
	}
	sid := m[1]
	for _, a := range idAttrRe.FindAllStringSubmatch(svg, -1) {
		x := a[1]
		if strings.Contains(x, sid) { // Mermaid's own scoped ids (chart-title-<sid>, <sid>_flowchart-...)
			continue
		}
		svg = strings.NewReplacer(` id="`+x+`"`, ` id="`+sid+"-"+x+`"`, "#"+x+")", "#"+sid+"-"+x+")", `"#`+x+`"`, `"#`+sid+"-"+x+`"`).Replace(svg)
	}
	return svg
}

// MermaidSources are the sources of the ```mermaid fences of a page body.
func MermaidSources(body []byte) []string {
	var out []string
	doc := md.Parser().Parse(text.NewReader(body))
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if f, ok := n.(*ast.FencedCodeBlock); ok && entering && string(f.Language(body)) == "mermaid" {
			out = append(out, fenceCode(f, body))
		}
		return ast.WalkContinue, nil
	})
	return out
}

func fenceCode(n *ast.FencedCodeBlock, source []byte) string {
	var code bytes.Buffer
	for i := 0; i < n.Lines().Len(); i++ {
		seg := n.Lines().At(i)
		code.Write(seg.Value(source))
	}
	return code.String()
}

func (r fenceRenderer) renderFence(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	if !entering {
		return ast.WalkContinue, nil
	}
	n := node.(*ast.FencedCodeBlock)
	code := bytes.NewBufferString(fenceCode(n, source))
	var info string
	if n.Info != nil {
		info = strings.TrimSpace(string(n.Info.Segment.Value(source)))
	}
	lang, attrs, _ := strings.Cut(info, "{")
	lang = strings.TrimSpace(lang)
	if lang == "evidence" {
		out, err := evidence(code.String())
		if err != nil {
			return ast.WalkStop, err
		}
		_, _ = w.WriteString(out)
		return ast.WalkSkipChildren, nil
	}
	if lang == "mermaid" {
		if r.fsys == nil {
			return ast.WalkStop, fmt.Errorf("a mermaid fence belongs in a page body")
		}
		out, err := DiagramHTML(r.fsys, code.String())
		if err != nil {
			return ast.WalkStop, err
		}
		_, _ = w.WriteString(out)
		return ast.WalkSkipChildren, nil
	}
	_, _ = w.WriteString("<pre")
	if info != lang {
		a, ok := strings.CutSuffix(strings.TrimSpace(attrs), "}")
		if !ok {
			return ast.WalkStop, fmt.Errorf("code fence %q: attributes must close with }", info)
		}
		for a = strings.TrimSpace(a); a != ""; {
			m := fenceAttrRe.FindStringSubmatch(a)
			if m == nil {
				return ast.WalkStop, fmt.Errorf("code fence %q: bad attribute at %q: want name, name=\"value\" or name='value'", info, a)
			}
			_, _ = w.WriteString(" data-nfltr-" + m[1])
			if v := m[2] + m[3]; strings.Contains(m[0], "=") {
				_, _ = w.WriteString(`="` + attrEscaper.Replace(v) + `"`)
			}
			a = a[len(m[0]):]
		}
	}
	_, _ = w.WriteString("><code")
	if lang != "" {
		_, _ = w.WriteString(` class="language-` + attrEscaper.Replace(lang) + `"`)
	}
	_, _ = w.WriteString(">" + codeEscaper.Replace(strings.TrimSuffix(code.String(), "\n")) + "</code></pre>\n")
	return ast.WalkSkipChildren, nil
}

// evidence renders an ```evidence block: a "Title:" line, then one
// "Name: value" line per row (Setup, Numbers, Reproduce, Limits); a line
// that starts with a space continues the line before it. Values are inline
// Markdown.
func evidence(src string) (string, error) {
	type row struct{ name, value string }
	var rows []row
	for line := range strings.SplitSeq(strings.TrimRight(src, "\n"), "\n") {
		if strings.HasPrefix(line, " ") && len(rows) > 0 {
			rows[len(rows)-1].value += " " + strings.TrimSpace(line)
			continue
		}
		name, value, ok := strings.Cut(line, ": ")
		if !ok || name == "" {
			return "", fmt.Errorf("evidence block: want a Name: value line, got %q", line)
		}
		rows = append(rows, row{name, value})
	}
	if len(rows) < 2 || rows[0].name != "Title" {
		return "", fmt.Errorf("evidence block: want a Title: line, then its rows")
	}
	title, err := Inline(rows[0].value)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(`<div class="evidence" role="group" aria-label="` + attrEscaper.Replace(plainText(string(title))) + "\">\n")
	b.WriteString(`  <p class="evidence-title">` + string(title) + "</p>\n  <dl>\n")
	for _, r := range rows[1:] {
		v, err := Inline(r.value)
		if err != nil {
			return "", err
		}
		b.WriteString("    <dt>" + codeEscaper.Replace(r.name) + "</dt><dd>" + string(v) + "</dd>\n")
	}
	b.WriteString("  </dl>\n</div>\n")
	return b.String(), nil
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

// plainText is the text of rendered inline HTML.
func plainText(h string) string {
	return html.UnescapeString(tagRe.ReplaceAllString(h, ""))
}
