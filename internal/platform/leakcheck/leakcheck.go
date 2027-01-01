// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package leakcheck asserts that a test left no leaked goroutine: one
// blocked forever on a channel, mutex or other sync primitive that no
// reachable code can unblock. It reads go1.27's goroutineleak profile, which
// runs a leak-detecting GC first, so the check needs no drain window or
// goroutine-count baseline and is not disturbed by goroutines of parallel
// tests that are still running. A goroutine blocked on reachable state (a
// live connection, a channel something still holds) is not a leak to it;
// keep count-based checks where those matter.
package leakcheck

import (
	"bytes"
	"runtime/pprof"
	"strings"
	"testing"
)

// Leaked returns the goroutineleak profile (stacks with counts) when it
// reports at least one leaked goroutine, and "" when it reports none.
func Leaked() (string, error) {
	var buf bytes.Buffer
	if err := pprof.Lookup("goroutineleak").WriteTo(&buf, 1); err != nil {
		return "", err
	}
	if strings.HasPrefix(buf.String(), "goroutineleak profile: total 0\n") {
		return "", nil
	}
	return buf.String(), nil
}

// Check fails tb with the leaked goroutines' stacks.
func Check(tb testing.TB) {
	tb.Helper()
	leaked, err := Leaked()
	if err != nil {
		tb.Fatalf("goroutineleak profile: %v", err)
	}
	if leaked != "" {
		tb.Errorf("leaked goroutines:\n%s", leaked)
	}
}
