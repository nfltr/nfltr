// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"flag"
	"fmt"
	"os"
)

// CommandUsagePrinter renders registry-driven --help output for a command
// followed by its flag defaults. The command registry lives in package
// main, so main overrides this default during init with a
// registry-backed implementation; packages that cannot import main
// (like workercli) call through this indirection instead. The default
// here is a minimal fallback for callers (e.g. tests) that never run
// main's init, so --help still prints the flag table.
var CommandUsagePrinter = func(name string, fs *flag.FlagSet) {
	if fs == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "Flags:")
	fs.PrintDefaults()
}
