// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package plugin is nfltr's plugin dispatch (git/kubectl style): `nfltr
// <sub>` for a command nfltr does not have runs another nfltr binary. The
// alias table maps the relay's commands to nfltr-relay and the browser's to
// nfltr-browser; no other name dispatches (an nfltr-<sub> on PATH adds
// no command). The binary is looked up next to the running executable,
// then on PATH; argv and the environment pass through unchanged, and on
// Unix the process is replaced, so the exit code and signals are the
// plugin's own.
package plugin

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Binaries shipped beside nfltr.
const (
	Relay = "nfltr-relay"
	// Browser is nfltr up and serve with browser direct paths (WebRTC),
	// which nfltr does not link.
	Browser = "nfltr-browser"
)

// Command is one alias: `nfltr <Name> args` runs `<Binary> <Name> args`, or
// `<Binary> args` when Drop is set (`nfltr relay serve` is `nfltr-relay
// serve`).
type Command struct {
	Name, Binary string
	Drop         bool
	// Desc is the one-line help `nfltr help` lists; empty for a hidden
	// command (plumbing the binary itself writes into configs).
	Desc string
}

// Commands is the alias table.
var Commands = []Command{
	{Name: "relay", Binary: Relay, Drop: true, Desc: "Run your own relay (beta): nfltr relay serve --data-dir DIR"},
	{Name: "browser", Binary: Browser, Drop: true, Desc: "nfltr up and serve with browser direct paths (WebRTC): nfltr browser up, nfltr browser serve"},
}

// orchCommands are the commands nfltr dispatched to nfltr-orch until orch
// left nfltr:
// `nfltr <one>` says where orch went instead of running anything.
var orchCommands = map[string]bool{"start": true, "orch": true, "node": true, "mcp": true, "worker": true, "harness": true, "claude-mcp": true, "copilot-mcp": true}

// Moved is what `nfltr name` prints for a command that left nfltr, or "".
func Moved(name string) string {
	if !orchCommands[name] {
		return ""
	}
	return "`nfltr " + name + "` moved out of nfltr: orchestration is nfltr-orch, which is not publicly available"
}

// Lookup returns the listed plugin named name.
func Lookup(name string) (Command, bool) {
	for _, c := range Commands {
		if c.Name == name {
			return c, true
		}
	}
	return Command{}, false
}

// Argv is the plugin's argument list (without its own name) for `nfltr
// <c.Name> args`.
func (c Command) Argv(args []string) []string {
	if c.Drop {
		return args
	}
	return append([]string{c.Name}, args...)
}

// ErrNotFound means the plugin binary is not installed.
var ErrNotFound = errors.New("not installed")

// Find returns the path of binary: next to the running executable (and,
// when that is a symlink, next to its target), else on PATH.
func Find(binary string) (string, error) {
	name := binary
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if exe, err := os.Executable(); err == nil {
		dirs := []string{filepath.Dir(exe)}
		if real, err := filepath.EvalSymlinks(exe); err == nil && filepath.Dir(real) != dirs[0] {
			dirs = append(dirs, filepath.Dir(real))
		}
		for _, d := range dirs {
			p := filepath.Join(d, name)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() && (runtime.GOOS == "windows" || fi.Mode()&0o111 != 0) {
				return p, nil
			}
		}
	}
	if p, err := exec.LookPath(binary); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s: %w", binary, ErrNotFound)
}

// InstallHint says how to install binary.
func InstallHint(binary string) string {
	switch binary {
	case Relay:
		return "nfltr update --apply --with relay (or: curl -fsSL https://nfltr.xyz/install.sh | sh -s -- --with relay)"
	case Browser:
		return "nfltr update --apply --with browser (or: curl -fsSL https://nfltr.xyz/install.sh | sh -s -- --with browser)"
	}
	return "put " + binary + " next to nfltr or on PATH"
}

// Installed reports whether binary is found.
func Installed(binary string) bool {
	_, err := Find(binary)
	return err == nil
}

// Run runs `nfltr <c.Name> args` as its plugin: it replaces this process on
// Unix and does not return then; elsewhere it runs the plugin and returns
// its exit code. A missing plugin returns an error saying how to install it.
func Run(c Command, args []string) (int, error) {
	path, err := Find(c.Binary)
	if err != nil {
		return 0, fmt.Errorf("`nfltr %s` needs %s, which is not installed next to nfltr or on PATH. Install it: %s", c.Name, c.Binary, InstallHint(c.Binary))
	}
	return run(path, append([]string{path}, c.Argv(args)...))
}
