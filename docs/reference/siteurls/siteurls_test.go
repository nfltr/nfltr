// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package siteurls

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestURL(t *testing.T) {
	for in, want := range map[string]string{
		"/docs/guides/own-relay":       "https://relay.nfltr.xyz/docs/guides/own-relay",
		"/docs/guides/share-local-app": "https://nfltr.xyz/docs/guides/share-local-app",
		"/docs/":                       "https://nfltr.xyz/docs/",
	} {
		if got := URL(in); got != want {
			t.Errorf("URL(%q) = %q, want %q", in, got, want)
		}
	}
}

// Moved is what the operator's site build checks against its products
// (TestCLIHostsFollowProducts there): sorted by Base, then Path, and each
// entry is where URL sends its path.
func TestMovedIsSortedAndMatchesURL(t *testing.T) {
	pages := Moved()
	if len(pages) == 0 {
		t.Fatal("Moved lists no page")
	}
	for i, p := range pages {
		if i > 0 && (pages[i-1].Base > p.Base || pages[i-1].Base == p.Base && pages[i-1].Path >= p.Path) {
			t.Errorf("Moved()[%d] %v is out of order after %v", i, p, pages[i-1])
		}
		if got := URL(p.Path); got != p.Base+p.Path {
			t.Errorf("URL(%q) = %q, want %q", p.Path, got, p.Base+p.Path)
		}
	}
}

// No source spells out a nfltr.xyz address of a page that lives on
// another host: printed links go through URL,
// so they name the page's current address, not the apex's redirect page.
func TestNoLiteralMovedPageURLs(t *testing.T) {
	lit := regexp.MustCompile(`https://nfltr\.xyz(/[A-Za-z0-9/_.-]*)`)
	for _, dir := range []string{"../../../cmd", "../../../internal"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".go") || strings.HasSuffix(p, ".ts")) || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, ".test.ts") {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range lit.FindAllStringSubmatch(string(data), -1) {
				if got := URL(m[1]); got != m[0] {
					t.Errorf("%s: %s is served at %s; print siteurls.URL(%q)", p, m[0], got, m[1])
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
