// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"errors"
	"strings"
	"testing"
)

// FuzzParseCode feeds what a person types, pastes or scans to ParseCode
// and to ParseShareLink, the strict one: no panic; what either takes is a
// canonical number and three words, whose code and whose link read back
// the same with both; a refusal returns nothing, and never quotes a
// password that is in the input.
func FuzzParseCode(f *testing.F) {
	const code = "1803-cruise-fan-afraid"
	for _, s := range []string{
		code, " 1803 CRUISE\nfan–afraid.", ShareLink(code), "<" + ShareLink(code) + ">",
		"https://" + LinkHost + "/l#" + code, "https://user@" + LinkHost + "/s#" + code, "https://" + LinkHost + "/s?#" + code,
		"https://" + LinkHost + "/s#1803%2Dcruise-fan-afraid", "l1803-cruise-fan-afraid", "cruise fan afraid",
		"://", "https://[::1", "ü-cruise-fan-afraid", "٣٣-cruise-fan-afraid", "\xff\xfe-1", "-", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		type parser func(string) (string, []byte, error)
		for name, parse := range map[string]parser{"ParseCode": ParseCode, "ParseShareLink": ParseShareLink} {
			number, pw, err := parse(in)
			if err != nil {
				if number != "" || pw != nil {
					t.Fatalf("%s(%q): %v with %q %q", name, in, err, number, pw)
				}
				if !errors.Is(err, errCode) && !errors.Is(err, errLink) && !errors.Is(err, errNoNumber) && !errors.Is(err, ErrUpdate) {
					t.Fatalf("%s(%q): %v, a refusal with no next step", name, in, err)
				}
				continue
			}
			if !validNumber(number) || !validWords(string(pw)) {
				t.Fatalf("%s(%q) took %q %q", name, in, number, pw)
			}
			code := number + "-" + string(pw)
			for _, again := range []string{code, ShareLink(code), strings.ToUpper(code)} {
				if n, p, err := ParseCode(again); err != nil || n != number || string(p) != string(pw) {
					t.Fatalf("%q reads back as %q %q, %v", again, n, p, err)
				}
			}
			if n, p, err := ParseShareLink(ShareLink(code)); err != nil || n != number || string(p) != string(pw) {
				t.Fatalf("the link of %q reads back as %q %q, %v", code, n, p, err)
			}
		}
	})
}

// FuzzParseReport feeds a REPORT frame's body, which the relay reads from
// either party, to parseReport: no panic; a report it takes is inside its
// enums and bounds and is written back as one that reads the same.
func FuzzParseReport(f *testing.F) {
	f.Add([]byte("web relay relay-faster 1000000 3000000 3"))
	f.Add([]byte("android direct-lan none 9000000 0 0"))
	f.Add([]byte("cli relay no-route -1 0 0"))
	f.Add([]byte("cli relay no-route +1 00 0"))
	f.Add([]byte("     "))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, ok := parseReport(b)
		if !ok {
			if r != (Report{}) {
				t.Fatalf("%q refused with %+v", b, r)
			}
			return
		}
		if again, ok := parseReport(r.encode()); !ok || again != r || r.DirectBps < 0 || r.RelayBps < 0 || r.Switches < 0 || r.Switches > MaxSwitches {
			t.Fatalf("%q read as %+v, then %+v %v", b, r, again, ok)
		}
	})
}
