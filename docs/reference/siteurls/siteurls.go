// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package siteurls answers where a page of the nfltr.xyz sites is served:
// most pages live on nfltr.xyz, a product's pages on its own host (e.g.
// relay.nfltr.xyz), so printed links name the page's current address
// instead of relying on the apex's redirect page. The site's
// build checks itself against this table, so a page moved to another host
// changes the table first.
package siteurls

import (
	"slices"
	"strings"
)

// Apex is the scheme and host of every site path Moved does not list.
const Apex = "https://nfltr.xyz"

// Page is a site path served at a host other than the apex.
type Page struct{ Path, Base string }

// moved is a static array (no init cost), sorted by Base, then Path.
var moved = [...]Page{
	{"/docs/guides/own-relay", "https://relay.nfltr.xyz"},
}

// Moved returns the site paths served at a host other than the apex.
func Moved() []Page { return slices.Clone(moved[:]) }

// URL is the absolute address of the site path p (root-relative, e.g.
// /docs/guides/own-relay, with an optional #fragment or ?query).
func URL(p string) string {
	key := p
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		key = p[:i]
	}
	for _, m := range moved {
		if m.Path == key {
			return m.Base + p
		}
	}
	return Apex + p
}
