// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"bytes"
	"flag"
	"strings"
	"testing"
	"time"
)

func TestLength(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]time.Duration{
		"90m": 90 * time.Minute, "24h": 24 * time.Hour, "2d": 48 * time.Hour, "1w": 168 * time.Hour,
		"1d12h": 36 * time.Hour, "1w2d": 216 * time.Hour, "1.5d": 36 * time.Hour, "0": 0, "-1d": -24 * time.Hour,
	} {
		if got, err := Length(s); err != nil || got != want {
			t.Errorf("Length(%q) = %v, %v, want %v", s, got, err, want)
		}
	}
	for _, s := range []string{"", "2", "d", "2 d", "2days", "1mo", "2D", "5md", "99999999999999w", "tomorrow"} {
		if got, err := Length(s); err == nil {
			t.Errorf("Length(%q) = %v, want refused", s, got)
		}
	}
}

// Every command's duration flag takes days and weeks, and one that is no
// length is refused with the lengths there are. The help stays the flag's
// own.
func TestParseFlagsTakesDaysAndWeeks(t *testing.T) {
	t.Parallel()
	flags := func() (*flag.FlagSet, *time.Duration, *bytes.Buffer) {
		var out bytes.Buffer
		fs := flag.NewFlagSet("nfltr access request", flag.ContinueOnError)
		fs.SetOutput(&out)
		return fs, fs.Duration("for", time.Hour, "how long"), &out
	}
	fs, dur, _ := flags()
	if err := ParseFlags(fs, []string{"--for", "2d"}); err != nil || *dur != 48*time.Hour {
		t.Errorf("--for 2d: %v, %v", *dur, err)
	}
	if v := fs.Lookup("for").Value.String(); v != "48h0m0s" {
		t.Errorf("the flag's value is %s after the parse", v)
	}
	fs, _, out := flags()
	if err := ParseFlags(fs, []string{"--for", "2 days"}); err == nil || !strings.Contains(err.Error(), "90m, 24h, 2d or 1w") {
		t.Errorf("--for '2 days': %v, want the lengths there are", err)
	}
	if !strings.Contains(out.String(), "90m, 24h, 2d or 1w") {
		t.Errorf("printed %q", out.String())
	}
	fs, _, out = flags()
	if err := ParseFlags(fs, []string{"--help"}); err != flag.ErrHelp || !strings.Contains(out.String(), "-for duration") {
		t.Errorf("--help: %v\n%s", err, out.String())
	}
}
