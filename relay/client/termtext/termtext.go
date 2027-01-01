// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package termtext is the one filter for text that a relay or a peer
// supplied and a terminal, a prompt or a list is about to show. Such text
// is never printed raw: a control character, a terminal escape or a
// newline would let its sender erase or add lines that read as the
// tool's own, a direction override would show one string for another,
// and a long one would push the true line off the screen.
package termtext

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Max is the most characters of one string Safe shows.
const Max = 200

// Safe is s as it may be shown: on one line, with every character that
// is not a plain visible one written as a Go escape (\n, \x1b, \u202e),
// and cut after Max characters, the cut said in bytes. Visible
// characters of any script are kept as they are; the only space kept is
// the ASCII one. Text that needs no change is returned as it is.
func Safe(s string) string { return safe(s, Max) }

// maxLong is the most characters of one string Long shows.
const maxLong = 2000

// Long is Safe for a sentence: a refusal that says what to do, or a line of a
// log, which a cut after Max characters would leave without its end.
func Long(s string) string { return safe(s, maxLong) }

func safe(s string, most int) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); n++ {
		if n == most {
			fmt.Fprintf(&b, "...(%d more bytes)", len(s)-i)
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == ' ' || unicode.IsGraphic(r) && !unicode.IsSpace(r) && r != utf8.RuneError:
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
		i += size
	}
	return b.String()
}

// Quote is Safe(s) in double quotes, a double quote in s written \": the
// words of another party, set apart from the tool's own.
func Quote(s string) string {
	return `"` + strings.ReplaceAll(Safe(s), `"`, `\"`) + `"`
}
