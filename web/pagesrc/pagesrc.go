// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package pagesrc renders the Markdown sources of the docs guides
// (web/docs/guides/*.md) and the blog posts (web/blog/*.md) into the pages
// the site ships at the same path as .html. The format is
// YAML front matter between
// "---" lines, then a Markdown body (goldmark, raw HTML allowed, heading
// attributes {#id}), with three fence kinds of its own: ```evidence blocks,
// ```mermaid diagrams (inline SVG made beforehand, DiagramPath) and code
// fences carrying runnable-example attributes (```bash {run expect="^503"}).
//
// The shipped binaries (nfltr, nfltr-orch, the hosted relay) do not import
// it: only site-build, the docs helper and tests do.
package pagesrc

import (
	"bytes"
	"cmp"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/util"
	"gopkg.in/yaml.v3"
)

// Ext is the extension of a page source; it ships as HTMLName(name).
const Ext = ".md"

// SeriesFile lists the blog's series, each with its posts in order.
const SeriesFile = "blog/series.yaml"

// siteURL is where the www site serves the sources (canonical, og:url);
// site-build moves a page's canonical to the site it lives on.
const siteURL = "https://nfltr.xyz/"

//go:embed layouts/*.html
var layoutFS embed.FS

var layouts = template.Must(template.New("").Funcs(template.FuncMap{
	"longDate": func(d string) string {
		t, _ := time.Parse(time.DateOnly, d)
		return t.Format("January 2, 2006")
	},
	// jsonLD is the front matter's structured data, verbatim.
	"jsonLD": func(s string) template.JS { return template.JS(s) }, // #nosec G203 -- the repository's own page source

}).ParseFS(layoutFS, "layouts/*.html"))

var md = newMarkdown(nil)

// newMarkdown is the Markdown renderer; fsys is web/, where a page's
// ```mermaid fences find their diagrams (nil: no diagrams).
func newMarkdown(fsys fs.FS) goldmark.Markdown {
	return goldmark.New(
		goldmark.WithExtensions(extension.Table),
		goldmark.WithParserOptions(parser.WithAttribute()),
		goldmark.WithRendererOptions(html.WithUnsafe(), renderer.WithNodeRenderers(util.Prioritized(fenceRenderer{fsys}, 100))),
	)
}

// HTMLName is the path a page source ships at: blog/x.md is blog/x.html.
func HTMLName(name string) string { return strings.TrimSuffix(name, Ext) + ".html" }

// IsSource reports whether name (a path under web/) is a page source: a
// .md file under docs/ or blog/.
func IsSource(name string) bool {
	return path.Ext(name) == Ext && (strings.HasPrefix(name, "docs/") || strings.HasPrefix(name, "blog/"))
}

// Meta is a page's front matter.
type Meta struct {
	Title         string   `yaml:"title"`          // the h1; posts: also the <title> (" | NFLTR Blog") and og:title
	HeadTitle     string   `yaml:"head_title"`     // guides: the <title>
	Description   string   `yaml:"description"`    // meta description (and og:description unless og_description)
	Section       string   `yaml:"section"`        // guides: the breadcrumb's last item
	Lead          string   `yaml:"lead"`           // guides: the summary under the h1 (inline Markdown)
	Date          string   `yaml:"date"`           // posts: YYYY-MM-DD
	Series        string   `yaml:"series"`         // posts: a series name in blog/series.yaml
	Scripts       []string `yaml:"scripts"`        // scripts loaded at the end of the body
	Keywords      string   `yaml:"keywords"`       // meta keywords
	Robots        string   `yaml:"robots"`         // meta robots (posts: index, follow)
	OGType        string   `yaml:"og_type"`        // Open Graph tags when set (posts: article)
	OGTitle       string   `yaml:"og_title"`       // default: title
	OGDescription string   `yaml:"og_description"` // default: description
	OGImage       string   `yaml:"og_image"`       // posts: https://nfltr.xyz/og.png
	ThemeColor    string   `yaml:"theme_color"`
	JSONLD        string   `yaml:"json_ld"` // structured data, verbatim
}

// series is one entry of blog/series.yaml.
type series struct {
	Name  string   `yaml:"name"`
	Posts []string `yaml:"posts"` // slugs, in reading order
}

// Parse splits a page source into its front matter and Markdown body.
func Parse(src []byte) (Meta, []byte, error) {
	var m Meta
	rest, ok := bytes.CutPrefix(src, []byte("---\n"))
	if !ok {
		return m, nil, fmt.Errorf("no front matter: a page source starts with a --- line")
	}
	front, body, ok := bytes.Cut(rest, []byte("\n---\n"))
	if !ok {
		return m, nil, fmt.Errorf("front matter has no closing --- line")
	}
	dec := yaml.NewDecoder(bytes.NewReader(front))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return m, nil, fmt.Errorf("front matter: %w", err)
	}
	return m, body, nil
}

// Render renders the page source name (e.g. "blog/x.md") read from fsys
// into its page.
func Render(fsys fs.FS, name string) (string, error) {
	src, err := fs.ReadFile(fsys, name)
	if err != nil {
		return "", err
	}
	m, body, err := Parse(src)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	var out bytes.Buffer
	if err := newMarkdown(fsys).Convert(body, &out); err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	p := page{Meta: m, Canonical: siteURL + strings.TrimSuffix(name, Ext), Body: template.HTML(out.String())} // #nosec G203 -- the repository's own page source
	layout := "guide"
	if strings.HasPrefix(name, "blog/") {
		layout = "post"
		err = p.post(fsys, strings.TrimSuffix(path.Base(name), Ext))
	} else {
		err = p.guide()
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	var b strings.Builder
	if err := layouts.ExecuteTemplate(&b, layout+".html", p); err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return b.String(), nil
}

// page is what a layout renders.
type page struct {
	Meta
	Canonical string
	Body      template.HTML
	Lead      template.HTML
	SeriesNav *seriesNav
}

type seriesNav struct {
	Name        string
	Part, Total int
	Items       []seriesItem
}

type seriesItem struct {
	Slug, Title string
	Current     bool
}

func (p *page) guide() error {
	if p.Title == "" || p.HeadTitle == "" || p.Description == "" || p.Section == "" {
		return fmt.Errorf("a guide needs title, head_title, description and section")
	}
	if p.OGType != "" {
		p.OGTitle = cmp.Or(p.OGTitle, p.Title)
		p.OGDescription = cmp.Or(p.OGDescription, p.Description)
	}
	if p.Meta.Lead != "" {
		lead, err := Inline(p.Meta.Lead)
		if err != nil {
			return err
		}
		p.Lead = lead
	}
	return nil
}

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func (p *page) post(fsys fs.FS, slug string) error {
	if p.Title == "" || p.Description == "" || !dateRe.MatchString(p.Date) || p.Series == "" {
		return fmt.Errorf("a post needs title, description, date (YYYY-MM-DD) and series")
	}
	if p.HeadTitle == "" {
		p.HeadTitle = p.Title + " | NFLTR Blog"
	}
	p.Robots = cmp.Or(p.Robots, "index, follow")
	p.OGType = cmp.Or(p.OGType, "article")
	p.OGTitle = cmp.Or(p.OGTitle, p.Title)
	p.OGDescription = cmp.Or(p.OGDescription, p.Description)
	p.OGImage = cmp.Or(p.OGImage, "https://nfltr.xyz/og.png")
	all, err := Series(fsys)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(s series) bool { return s.Name == p.Series })
	if i < 0 {
		return fmt.Errorf("series %q is not in %s", p.Series, SeriesFile)
	}
	nav := &seriesNav{Name: p.Series, Total: len(all[i].Posts)}
	for n, s := range all[i].Posts {
		src, err := fs.ReadFile(fsys, "blog/"+s+Ext)
		if err != nil {
			return fmt.Errorf("series %q: %w", p.Series, err)
		}
		m, _, err := Parse(src)
		if err != nil {
			return fmt.Errorf("series %q: blog/%s%s: %w", p.Series, s, Ext, err)
		}
		nav.Items = append(nav.Items, seriesItem{Slug: s, Title: m.Title, Current: s == slug})
		if s == slug {
			nav.Part = n + 1
		}
	}
	if nav.Part == 0 {
		return fmt.Errorf("series %q in %s does not list %s", p.Series, SeriesFile, slug)
	}
	p.SeriesNav = nav
	return nil
}

// Series reads blog/series.yaml.
func Series(fsys fs.FS) ([]series, error) {
	data, err := fs.ReadFile(fsys, SeriesFile)
	if err != nil {
		return nil, err
	}
	var all []series
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&all); err != nil {
		return nil, fmt.Errorf("%s: %w", SeriesFile, err)
	}
	return all, nil
}

// Inline renders one paragraph of Markdown without its <p>.
func Inline(s string) (template.HTML, error) {
	var b bytes.Buffer
	if err := md.Convert([]byte(s), &b); err != nil {
		return "", err
	}
	out := strings.TrimSpace(b.String())
	inner, ok := strings.CutPrefix(out, "<p>")
	if inner, ok2 := strings.CutSuffix(inner, "</p>"); ok && ok2 && !strings.Contains(inner, "<p>") {
		return template.HTML(inner), nil // #nosec G203 -- rendered from the repository's own page source
	}
	return "", fmt.Errorf("want one paragraph of inline Markdown, got %q", s)
}

// WebFS is web/ at dir as tools read it: os.DirFS without node_modules,
// npm's tree, which the CI web job's npm ci rewrites while the Go test
// job reads web/ in the same checkout. fs.WalkDir and
// os.CopyFS list directories through ReadDir, so neither sees it.
func WebFS(dir string) fs.FS { return webFS{os.DirFS(dir)} }

type webFS struct{ fs.FS }

func (w webFS) ReadDir(name string) ([]fs.DirEntry, error) {
	es, err := fs.ReadDir(w.FS, name)
	return slices.DeleteFunc(es, func(e fs.DirEntry) bool { return e.Name() == "node_modules" }), err
}
