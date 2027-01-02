// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"strings"
)

// ReorderArgs moves positional arguments to the end so Go's flag package
// parses every flag of fs first. It asks fs which flags take a value, so a
// bool flag does not swallow the positional after it (--share 8080). A lone
// "-" (stdin) is a flag's value after a flag that takes one (--token -), as
// flag.Parse reads it, else positional; every argument after "--" is
// positional.
// Example: ["8080", "--share", "--name", "x"] → ["--share", "--name", "x", "8080"]
func ReorderArgs(fs *flag.FlagSet, args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(append(flags, "--"), append(positional, args[i+1:]...)...)
		case a == "-" || !strings.HasPrefix(a, "-"):
			positional = append(positional, a)
		default:
			flags = append(flags, a)
			if i+1 < len(args) && (args[i+1] == "-" || !strings.HasPrefix(args[i+1], "-")) && takesValue(fs, a) {
				flags = append(flags, args[i+1])
				i++
			}
		}
	}
	return append(flags, positional...)
}

// takesValue reports whether flag argument a ("-x" or "--x", without "=")
// consumes the next argument: false for a bool flag of fs. An unknown flag
// is left to fs.Parse's error.
func takesValue(fs *flag.FlagSet, a string) bool {
	name := strings.TrimLeft(a, "-")
	if strings.Contains(name, "=") {
		return false
	}
	f := fs.Lookup(name)
	if f == nil {
		return true
	}
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return !ok || !b.IsBoolFlag()
}

// ParseInterspersed parses fs from args with flags and positional
// arguments in any order, and returns the positional ones. Unlike
// ReorderArgs it asks fs which flags take a value, so a bool flag before a
// positional argument (--json home/db) does not swallow it.
func ParseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := ParseFlags(fs, args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional, args = append(positional, args[0]), args[1:]
	}
}
