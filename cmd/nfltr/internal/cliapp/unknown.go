// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliapp

import (
	"fmt"
	"strings"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/cliutil"
)

// UnknownCommandHint is what `<bin> <name>` prints for a name no command
// has: one line, a did-you-mean when a listed command is near, and where the
// full list is (a mis-quoted `nfltr "orch doctor"`
// printed the whole help after the error).
func (a *App) UnknownCommandHint(name string) string {
	msg := fmt.Sprintf("%s: unknown command %q", a.Bin, name)
	if s := a.suggestCommand(name); s != "" {
		msg += fmt.Sprintf("; did you mean `nfltr %s`?", s)
	}
	return msg + fmt.Sprintf(" Run `%s help` for the list of commands.", a.Bin)
}

// listedNames are the commands help lists: the registry's visible ones and
// the plugins'.
func (a *App) listedNames() []string {
	var names []string
	for _, c := range a.VisibleCommands() {
		names = append(names, c.Name)
	}
	for _, p := range a.pluginList() {
		names = append(names, p.Name)
	}
	return names
}

// suggestCommand is the listed command closest to name: the same words
// unquoted when the first one is a command, else the one within two edits.
func (a *App) suggestCommand(name string) string {
	fields := strings.Fields(strings.ToLower(name))
	names := a.listedNames()
	listed := func(n string) bool {
		for _, l := range names {
			if l == n {
				return true
			}
		}
		return false
	}
	switch {
	case len(fields) > 1:
		if listed(fields[0]) {
			return strings.Join(fields, " ")
		}
		return ""
	case len(fields) == 0:
		return ""
	}
	best, bestD := "", 3
	for _, n := range names {
		if d := cliutil.EditDistance(fields[0], n); d < bestD && d <= len(fields[0])/2 {
			best, bestD = n, d
		}
	}
	return best
}
