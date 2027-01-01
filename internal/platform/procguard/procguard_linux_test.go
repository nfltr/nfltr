// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package procguard

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func TestParseProcStatStartTicksHandlesHostileComm(t *testing.T) {
	const rest = " S 1 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 10 18446744073709551615"
	for _, comm := range []string{"sleep", "a b) c (d", "(x)"} {
		got, ok := parseProcStatStartTicks("42 (" + comm + ")" + rest)
		if !ok || got != 12345 {
			t.Fatalf("comm %q: got %d,%v want 12345,true", comm, got, ok)
		}
	}
	for _, bad := range []string{"", "42 (x", "42 (x) S 1 2", "42 (x)" + " S 1 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 -5 1 1 1"} {
		if _, ok := parseProcStatStartTicks(bad); ok {
			t.Fatalf("parseProcStatStartTicks(%q) ok, want failure", bad)
		}
	}
}

// /proc/uptime is read exactly: a child started in the uptime's own clock
// tick has elapsed 0, never a nanosecond below (1.8 % of centisecond values
// fell short as a float).
func TestParseProcUptimeIsExact(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"1024.07 4000.00\n": 102407 * (time.Second / procClockTicksPerSecond),
		"33.73 1.00":        3373 * (time.Second / procClockTicksPerSecond),
		"5":                 5 * time.Second,
		"0.5 0":             500 * time.Millisecond,
	} {
		if got, ok := parseProcUptime(raw); !ok || got != want {
			t.Errorf("parseProcUptime(%q) = %v, %v; want %v", raw, got, ok, want)
		}
	}
	for cs := int64(0); cs < 200000; cs++ {
		raw := strconv.FormatInt(cs/100, 10) + "." + fmt.Sprintf("%02d", cs%100)
		if got, _ := parseProcUptime(raw); got != time.Duration(cs)*(time.Second/procClockTicksPerSecond) {
			t.Fatalf("parseProcUptime(%q) = %v, want %d ticks exactly", raw, got, cs)
		}
	}
	for _, bad := range []string{"", "-1.00", "x.00", "1.x", "1.0000000001"} {
		if _, ok := parseProcUptime(bad); ok {
			t.Errorf("parseProcUptime(%q) ok, want failure", bad)
		}
	}
}

func TestStartTimeMatchesFreshChildUnderChurn(t *testing.T) {
	// Regression: procps ps raced its uptime sample against process creation
	// and reported a start ~60 years in the future for fresh processes under
	// load. A just-started child must always read as started moments ago.
	for i := 0; i < 300; i++ {
		before, clock := time.Now(), stalltest.Start(t)
		cmd := exec.Command("sleep", "5")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		got, ok := StartTime(cmd.Process.Pid)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if !ok {
			t.Fatalf("iteration %d: StartTime unavailable for a live child", i)
		}
		if d := got.Sub(before); d < -2*time.Second || d > 2*time.Second+clock.Stalled() {
			t.Fatalf("iteration %d: StartTime = %v, %v from the spawn; want within 2s", i, got, d)
		}
	}
}

func TestStartTimeFalseForGoneAndInvalidPID(t *testing.T) {
	if _, ok := StartTime(0); ok {
		t.Fatal("StartTime(0) ok")
	}
	if _, ok := StartTime(1 << 30); ok {
		t.Fatal("StartTime(nonexistent) ok")
	}
	if _, ok := StartTime(os.Getpid()); !ok {
		t.Fatal("StartTime(self) unavailable")
	}
}
