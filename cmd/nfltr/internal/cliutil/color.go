// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"os"

	"golang.org/x/term"
)

// ANSI color codes for terminal output.
var (
	ColorReset  = "\033[0m"
	ColorBold   = "\033[1m"
	ColorDim    = "\033[2m"
	ColorRed    = "\033[31m"
	ColorGreen  = "\033[32m"
	ColorYellow = "\033[33m"
	ColorCyan   = "\033[36m"
)

func init() {
	// Respect NO_COLOR convention (https://no-color.org/) and detect non-TTY.
	if os.Getenv("NO_COLOR") != "" || (!term.IsTerminal(int(os.Stderr.Fd())) && !term.IsTerminal(int(os.Stdout.Fd()))) {
		ColorReset = ""
		ColorBold = ""
		ColorDim = ""
		ColorRed = ""
		ColorGreen = ""
		ColorYellow = ""
		ColorCyan = ""
	}
}

// Bold wraps s in bold ANSI escape codes.
func Bold(s string) string { return ColorBold + s + ColorReset }

// Dim wraps s in dim ANSI escape codes.
func Dim(s string) string { return ColorDim + s + ColorReset }

// Green wraps s in green ANSI escape codes.
func Green(s string) string { return ColorGreen + s + ColorReset }

// Red wraps s in red ANSI escape codes.
func Red(s string) string { return ColorRed + s + ColorReset }

// Yellow wraps s in yellow ANSI escape codes.
func Yellow(s string) string { return ColorYellow + s + ColorReset }

// Cyan wraps s in cyan ANSI escape codes.
func Cyan(s string) string { return ColorCyan + s + ColorReset }

// StatusColor returns the status code wrapped in the appropriate color.
func StatusColor(code int) string {
	s := fmt.Sprintf("%d", code)
	switch {
	case code >= 500:
		return Red(s)
	case code >= 400:
		return Yellow(s)
	default:
		return Green(s)
	}
}
