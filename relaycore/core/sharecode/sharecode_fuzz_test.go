// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sharecode

import (
	"slices"
	"strings"
	"testing"
)

// FuzzValidCode fuzzes the share-code check every store's Issue and
// Validate run on untrusted codes (URL path, SNI label): no panic, the
// answer is deterministic, an accepted code is the 26-char base32 form,
// and generated codes validate.
func FuzzValidCode(f *testing.F) {
	for _, seed := range slices.Concat(validCodes, invalidCodes, []string{
		"fresh-crest", New(), strings.ToUpper(New()), New() + "=",
		"-" + strings.Repeat("0", 32),
	}) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, code string) {
		ok := Valid(code)
		if ok != Valid(code) {
			t.Fatalf("%q: not deterministic", code)
		}
		if ok && (len(code) != codeLen || strings.Trim(code, "abcdefghijklmnopqrstuvwxyz234567") != "") {
			t.Fatalf("%q accepted", code)
		}
		if gen := New(); !Valid(gen) {
			t.Fatalf("generated %q rejected", gen)
		}
	})
}
