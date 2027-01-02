// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package docs

import (
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// chrome is the site build's (in the operator's private repository), never content here.
var chrome = []string{"blog.js", "color-mode.js", "components.js", "doc.css"}

// TestFSIsTheContent: FS holds every file of web/docs except the Go files
// and the chrome, so a new page (or a new kind of file) cannot be left out
// of what the site build vendors, and no chrome leaks into it.
func TestFSIsTheContent(t *testing.T) {
	list := func(fsys fs.FS, keep func(string) bool) []string {
		var out []string
		err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && keep(p) {
				out = append(out, p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	want := list(os.DirFS("."), func(p string) bool {
		return !strings.HasSuffix(p, ".go") && !slices.Contains(chrome, p) && !strings.HasPrefix(path.Base(p), ".")
	})
	got := list(FS, func(string) bool { return true })
	if !slices.Equal(got, want) {
		t.Fatalf("docs.FS = %q\nwant the content files %q", got, want)
	}
	for _, c := range chrome {
		if _, err := fs.Stat(FS, c); err == nil {
			t.Errorf("chrome %s is in docs.FS", c)
		}
	}
}

// TestGuideImagesExist: every image a guide shows (src="/docs/guides/images/…")
// is in FS, and every image in guides/images is shown by a guide.
func TestGuideImagesExist(t *testing.T) {
	src := regexp.MustCompile(`src="/docs/(guides/images/[^"]+)"`)
	shown := map[string]bool{}
	guides, _ := fs.Glob(FS, "guides/*.md")
	for _, g := range guides {
		b, err := fs.ReadFile(FS, g)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range src.FindAllStringSubmatch(string(b), -1) {
			shown[m[1]] = true
			if _, err := fs.Stat(FS, m[1]); err != nil {
				t.Errorf("%s shows %s, which is not in docs.FS", g, m[1])
			}
		}
	}
	images, _ := fs.Glob(FS, "guides/images/*")
	for _, i := range images {
		if !shown[i] {
			t.Errorf("%s: no guide shows it (delete it)", i)
		}
	}
}

// TestNoOrchPointer: orch left nfltr (it is private and frozen), so no page mentions it or sends a
// reader to its site or installer; orch.nfltr.xyz is retired and
// github.com/nfltr/agent-platform-example is deleted. The blog and
// site sources are covered by a TestNoOrchPointer elsewhere.
func TestNoOrchPointer(t *testing.T) {
	err := fs.WalkDir(FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(FS, p)
		for _, bad := range []string{"orch.nfltr.xyz", "agent-platform-example", "nfltr-orch", "nfltr orch"} {
			if err == nil && strings.Contains(string(b), bad) {
				t.Errorf("%s mentions %s; orch is not part of nfltr's docs", p, bad)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
