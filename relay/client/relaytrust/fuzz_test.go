// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaytrust

import (
	"encoding/hex"
	"strings"
	"testing"
)

// FuzzParsePin feeds a certificate pin as another party hands it over (the
// fingerprint a relay operator prints, pasted into a flag or PinEnv) to
// ParsePin: no panic; what it accepts is Fingerprint's form (64 lowercase
// hex digits) and canonical (it parses to itself), and the forms it
// documents (upper case, colons, a "SHA256:" prefix) of that pin parse back
// to it.
func FuzzParsePin(f *testing.F) {
	fp := Fingerprint([]byte("a relay certificate"))
	f.Add(fp)
	f.Add(" " + strings.ToUpper(fp) + "\n")
	f.Add("SHA256:" + colons(strings.ToUpper(fp)))
	f.Add("sha256:" + fp)
	f.Add(fp[:62])
	f.Add(fp + "00")
	f.Add("sha256:sha256:" + fp)
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		pin, err := ParsePin(s)
		if err != nil {
			if pin != "" {
				t.Fatalf("refused %q but returned %q", s, pin)
			}
			return
		}
		if b, err := hex.DecodeString(pin); err != nil || len(b) != 32 || pin != strings.ToLower(pin) {
			t.Fatalf("%q parsed to %q: not a lowercase SHA-256 hex", s, pin)
		}
		for _, form := range []string{pin, strings.ToUpper(pin), colons(pin), "SHA256:" + colons(strings.ToUpper(pin))} {
			if again, err := ParsePin(form); err != nil || again != pin {
				t.Fatalf("%q parsed to %q; its form %q parses to %q, %v", s, pin, form, again, err)
			}
		}
	})
}
