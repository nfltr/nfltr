// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package sharesecret

import (
	"fmt"
	"strings"
	"testing"
)

// FuzzParseParams feeds an arbitrary parameter field of a sealed value
// ("m=<n>,t=<n>,p=<n>", the third '$' field) to parseParams, the strict parse
// SecretMatches runs before any argon2 work. The sealed value is the share
// store's own Seal output handed back by the grant verifier, never a
// visitor's bytes; this guards a corrupt or hostile row. No panic; an
// accepted field is three plain-decimal fields with p within 8 bits and m, t
// within 32 bits, and formatting the parsed values back parses to the same
// values (leading zeros are accepted, so the text itself need not match).
func FuzzParseParams(f *testing.F) {
	sealed := Seal("hunter2")
	f.Add(strings.Split(sealed, "$")[3])
	f.Add("m=65536,t=10,p=8")
	f.Add("m=0,t=0,p=0")
	f.Add("m=08,t=2,p=1")
	f.Add("m=4294967296,t=2,p=1")
	f.Add("m=1,t=1,p=256")
	f.Add("m=+1,t=1,p=1")
	f.Add("m=1,t=1,p=1,x=1")
	f.Add("t=1,m=1,p=1")
	f.Add("m=,t=,p=")
	f.Fuzz(func(t *testing.T, s string) {
		mem, passes, threads, ok := parseParams(s)
		if !ok {
			return
		}
		if mem > 1<<32-1 || passes > 1<<32-1 || threads > 255 {
			t.Fatalf("%q: accepted m=%d t=%d p=%d beyond their bit sizes", s, mem, passes, threads)
		}
		for _, field := range strings.Split(s, ",") {
			if strings.Trim(field[2:], "0123456789") != "" {
				t.Fatalf("%q: accepted non-decimal field %q", s, field)
			}
		}
		again := fmt.Sprintf("m=%d,t=%d,p=%d", mem, passes, threads)
		m2, t2, p2, ok2 := parseParams(again)
		if !ok2 || m2 != mem || t2 != passes || p2 != threads {
			t.Fatalf("%q -> %q reparsed m=%d t=%d p=%d ok=%v", s, again, m2, t2, p2, ok2)
		}
	})
}
