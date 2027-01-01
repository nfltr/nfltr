// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapp

import (
	"errors"
	"strings"
)

// DocsFiles are where a binary's generated reference lives: its regions of
// the shared public page and its own markdown file. Text between a begin
// and end marker is owned by that binary's `docs generate`.
type DocsFiles struct {
	Title            string // the markdown reference's title
	HTMLPath, MDPath string
	// Begin/End mark the reference regions, SidebarBegin/SidebarEnd the
	// page's sidebar region.
	Begin, End, SidebarBegin, SidebarEnd string
	// SidebarLabel, when set, labels one sidebar section holding every
	// command (else a section per category).
	SidebarLabel string
	// HeadingID and Heading are the HTML region's <h2>; Intro the paragraph
	// under it.
	HeadingID, Heading, Intro string
}

// ReplaceGeneratedRegion replaces the text between begin and end.
func ReplaceGeneratedRegion(text, begin, end, content string) (string, error) {
	i := strings.Index(text, begin)
	j := strings.Index(text, end)
	if i < 0 || j < i {
		return "", errors.New("missing generated-region markers " + begin + " … " + end)
	}
	return text[:i+len(begin)] + "\n" + content + text[j:], nil
}
