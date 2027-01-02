// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package docs is nfltr's public documentation content, exported for the
// site build: the pages under web/docs as a module consumer vendors them. The site's
// chrome (doc.css, components.js, color-mode.js, blog.js) is
// the operator's private repository's: its site build owns and ships it.
package docs

import "embed"

// FS holds the docs pages at their paths under web/docs: index.html,
// cli.html, the Markdown pages, guides/*.md, the guides' screenshots
// (guides/images/*.png) and features/*.html.
//
//go:embed *.html *.md guides/*.md guides/images/*.png features/*.html
var FS embed.FS
