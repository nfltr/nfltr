// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
)

// Termux on Android may start a program through the system linker
// (linker64 <program> <args>), which leaves the program's own path in
// argv[1]: drop it, so the command is argv[1] as on every other platform.
func init() { os.Args = dropProgramArg(os.Args, "/proc/self/exe") }

func dropProgramArg(args []string, self string) []string {
	if len(args) < 2 || !filepath.IsAbs(args[1]) {
		return args
	}
	arg, err := os.Stat(args[1])
	if err != nil || !arg.Mode().IsRegular() {
		return args
	}
	switch filepath.Base(args[0]) {
	case "linker", "linker64":
	default:
		if !sameFile(self, arg) && !sameFile(args[0], arg) {
			return args
		}
	}
	return append(args[:1:1], args[2:]...)
}

func sameFile(path string, fi os.FileInfo) bool {
	other, err := os.Stat(path)
	return err == nil && os.SameFile(other, fi)
}
