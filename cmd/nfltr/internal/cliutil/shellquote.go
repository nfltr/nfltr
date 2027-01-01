// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import "strings"

// ShellQuote quotes s for a POSIX shell: a word of safe characters stays
// bare, anything else is single-quoted.
func ShellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=@,") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
