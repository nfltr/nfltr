// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/relaylist"
)

// testSuffix ends every test code's number: relay 1 of a list with
// code_relay_digits 2 (relaylist.List.Number).
const testSuffix = "01"

// numberOf is the code number of o at the test relay.
func numberOf(o Opened) string { return strconv.Itoa(o.Channel) + testSuffix }

// channelOf is the channel of a test code's number (0: not one).
func channelOf(num string) int {
	_, ch, _ := relaylist.Split(num, len(testSuffix))
	return ch
}

// TestCodeOneNumber: a code is one number, the channel then
// the relay's suffix, and three words; the signed list's code_relay_digits
// splits it, so NewCode, ParseCode and the link carry the number whole.
func TestCodeOneNumber(t *testing.T) {
	t.Parallel()
	l := relaylist.List{Seq: 1, Epoch: 1, Expires: time.Now().Add(time.Hour), CodeRelayDigits: 2,
		Relays: []relaylist.Relay{{ID: 3, URL: "https://ferry-r3.nfltr.xyz", Region: "de", Weight: 1}}}
	num, err := l.Number(3, 225)
	if err != nil {
		t.Fatal(err)
	}
	code, pw, err := NewCode(num)
	if err != nil || !strings.HasPrefix(code, "22503-") || strings.Count(code, "-") != 3 {
		t.Fatalf("NewCode(%q) = %q %v, want 22503-<word>-<word>-<word>", num, code, err)
	}
	for _, in := range []string{code, ShareLink(code)} {
		n, got, err := ParseCode(in)
		h := l.Resolve(n)
		if err != nil || string(got) != string(pw) || len(h) != 1 || h[0].Relay.ID != 3 || h[0].Channel != 225 {
			t.Fatalf("ParseCode(%q) = %q %q %v, resolved %+v; want relay 3 channel 225", in, n, got, err, h)
		}
	}
}

// TestParseCodeTyped: a code is read the way people type or paste it
// ("3 18 cruise fan afraid" on Windows ended in err_core).
func TestParseCodeTyped(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"1803-cruise-fan-afraid",
		"1803 cruise fan afraid",
		"  1803   cruise   fan afraid  ",
		"1803\ncruise\r\nfan afraid",
		"1803–cruise‐fan−afraid",
		"1803.cruise.fan.afraid",
		"1803_cruise_fan_afraid",
		"1803 -- cruise, fan; afraid",
		"1803-CRUISE-Fan-afraid",
		"\"1803-cruise-fan-afraid.\"",
		"https://ferry.nfltr.xyz/s#1803-cruise-fan-afraid",
		"<https://ferry.nfltr.xyz/s#1803-cruise-fan-afraid>.",
		" https://ferry.nfltr.xyz/s#1803-cruise-fan-afraid\n",
	} {
		n, pw, err := ParseCode(in)
		if err != nil || n != "1803" || string(pw) != "cruise-fan-afraid" {
			t.Errorf("ParseCode(%q) = %q %q %v, want 1803 cruise-fan-afraid", in, n, pw, err)
		}
	}
	for _, bad := range []string{
		"1803 cruise fan", "1803 cruise fan afraid zoo", "1803 crüise fan afraid", "01803 cruise fan afraid",
		"1803 cruisefan afraid", "18 03 cruise fan afraid", "3-18-cruise-fan-afraid", "３803 cruise fan afraid",
		"8 cruise fan afraid", "https://ferry.nfltr.xyz/s#1803 cruise fan afraid", "https://evil.example/s#1803-cruise-fan-afraid",
	} {
		_, _, err := ParseCode(bad)
		if err == nil || strings.Contains(err.Error(), "afraid") || !(strings.Contains(err.Error(), "scan the QR") || strings.Contains(err.Error(), "type its code")) {
			t.Errorf("ParseCode(%q): %v, want the code or link refusal that names the next step", bad, err)
		}
	}
	// the link stays strict (F6): the lenient reading is the code box's only
	if _, _, err := ParseShareLink("https://ferry.nfltr.xyz/s#1803.cruise.fan.afraid"); err == nil {
		t.Error("ParseShareLink took a fragment that is not the canonical code")
	}
}

// TestShareFormVersion: a share link's path letter is its form's version
// (/s the code form, /l reserved for the LAN form) and a code starts with a
// digit; any other letter, or a code that starts with a letter, is a newer
// nfltr's form: ErrUpdate, naming nfltr update and never the input.
func TestShareFormVersion(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"https://ferry.nfltr.xyz/l#1803-cruise-fan-afraid",
		"https://ferry.nfltr.xyz/l#anything.a.newer.form.writes",
		"https://ferry.nfltr.xyz/x#1803-cruise-fan-afraid",
		"https://ferry.nfltr.xyz/a?q=1#cruise",
		"https://FERRY.nfltr.xyz/l#1803-cruise-fan-afraid",
		"l1803-cruise-fan-afraid",
		"l-cruise-fan-afraid",
	} {
		_, _, err := ParseCode(in)
		if !errors.Is(err, ErrUpdate) || !strings.Contains(err.Error(), "nfltr update") || strings.Contains(err.Error(), "cruise") {
			t.Errorf("ParseCode(%q): %v, want the update refusal naming nfltr update", in, err)
		}
	}
	// Only a well-formed code with an unknown version letter (and number)
	// is a newer form: junk, or the nearest wrong input, is not a share
	// code, never "update".
	for _, in := range []string{"nonsense", "l1803-cruise-fan-nonsense", "l1803-cruise-fan", "l1803x-cruise-fan-afraid", "ll-cruise-fan-afraid", "1803x-cruise-fan-afraid"} {
		_, _, err := ParseCode(in)
		if err == nil || errors.Is(err, ErrUpdate) || !strings.Contains(err.Error(), "that is not a share code") {
			t.Errorf("ParseCode(%q): %v, want the not-a-share-code refusal", in, err)
		}
	}
	// A code typed without its number is not a newer form: the refusal
	// shows where the number goes, never "update".
	for _, in := range []string{"cruise fan afraid", "Cruise-Fan", "cruise"} {
		_, _, err := ParseCode(in)
		if err == nil || errors.Is(err, ErrUpdate) || !strings.Contains(err.Error(), "starts with its number") || strings.Contains(err.Error(), "cruise") {
			t.Errorf("ParseCode(%q): %v, want the starts-with-its-number refusal", in, err)
		}
	}
	for _, in := range []string{
		"https://evil.example/l#1803-cruise-fan-afraid",
		"http://ferry.nfltr.xyz/l#1803-cruise-fan-afraid",
		"https://ferry.nfltr.xyz/#1803-cruise-fan-afraid",
		"https://ferry.nfltr.xyz/ll#1803-cruise-fan-afraid",
		"https://ferry.nfltr.xyz/S#1803-cruise-fan-afraid",
		"https://ferry.nfltr.xyz/1#1803-cruise-fan-afraid",
	} {
		if _, _, err := ParseShareLink(in); err == nil || errors.Is(err, ErrUpdate) {
			t.Errorf("ParseShareLink(%q): %v, want the not-a-share-link refusal", in, err)
		}
	}
}
