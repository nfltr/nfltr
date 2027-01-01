// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

// SubCmd describes a sub-command of a parent command.
type SubCmd struct {
	Name    string // e.g. "send"
	Usage   string // e.g. "send <target> [message]"
	Aliases []string
	Desc    string // e.g. "Send a file or directory to a peer"
}

// HelpSection is an additional section rendered in command-specific help.
type HelpSection struct {
	Title string
	Lines []string
}

// CommandHelpDoc is the registry-driven help content for a CLI command.
type CommandHelpDoc struct {
	UsageLine   string
	SubCommands []SubCmd
	Sections    []HelpSection
	Examples    []string
	Footer      []string
}

// CommandHelpDocProvider returns the CommandHelpDoc for a command.
type CommandHelpDocProvider func() CommandHelpDoc
