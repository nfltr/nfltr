// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package termtext

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// TestSafe: nothing a terminal acts on comes through, visible text of any
// script does, and the length is bounded.
func TestSafe(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                          "",
		"ana@example.com":           "ana@example.com",
		"Zoë Müller 日本語":            "Zoë Müller 日本語",
		"a\nb\r\tc":                 `a\nb\r\tc`,
		"\x1b[2Kgone":               `\x1b[2Kgone`,
		"bell\a del\x7f c1\u009b":   `bell\x07 del\x7f c1\x9b`,
		"\u202egro.elpmaxe@ana":     `\u202egro.elpmaxe@ana`,
		"iso\u2066late\u2069":       `iso\u2066late\u2069`,
		"zero\u200bwidth \ufeffbom": `zero\u200bwidth \ufeffbom`,
		"wide\u00a0space\u3000rows": `wide\xa0space\u3000rows`,
		"line\u2028sep":             `line\u2028sep`,
		"bad\xff utf8":              `bad\xff utf8`,
		"tag\U000e0041":             `tag\U000e0041`,
		`back\slash "quote"`:        `back\slash "quote"`,
		strings.Repeat("é", Max+3):  strings.Repeat("é", Max) + "...(6 more bytes)",
		strings.Repeat("\n", Max+1): strings.Repeat(`\n`, Max) + "...(1 more bytes)",
		strings.Repeat("a", Max):    strings.Repeat("a", Max),
	} {
		if got := Safe(in); got != want {
			t.Errorf("Safe(%q) = %q; want %q", in, got, want)
		}
	}
	if got, want := Quote("say \"hi\"\n"), `"say \"hi\"\n"`; got != want {
		t.Errorf("Quote = %s; want %s", got, want)
	}
}

// FuzzSafe: whatever the input, the output is one line of visible
// characters and ASCII spaces, bounded, and safe text is unchanged.
func FuzzSafe(f *testing.F) {
	f.Add("a\x1b[2K\u202e\xff")
	f.Fuzz(func(t *testing.T, s string) {
		got := Safe(s)
		if len(got) > Max*10+40 {
			t.Fatalf("%d bytes shown", len(got))
		}
		for _, r := range got {
			if r != ' ' && (!unicode.IsGraphic(r) || unicode.IsSpace(r) || r == utf8.RuneError) {
				t.Fatalf("Safe(%q) = %q shows %U", s, got, r)
			}
		}
		if utf8.RuneCountInString(got) <= Max && Safe(got) != got { // escapes may take a short s past Max
			t.Fatalf("Safe(%q) = %q changes when filtered again", s, got)
		}
	})
}

func TestLongKeepsASentencesEnd(t *testing.T) {
	t.Parallel()
	s := strings.Repeat("a", Max) + "\n\x1b[2K; run nfltr status"
	if got, want := Long(s), strings.Repeat("a", Max)+`\n\x1b[2K; run nfltr status`; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := Long(strings.Repeat("a", maxLong+5)); !strings.HasSuffix(got, "a...(5 more bytes)") {
		t.Errorf("not cut: %d bytes", len(got))
	}
}
