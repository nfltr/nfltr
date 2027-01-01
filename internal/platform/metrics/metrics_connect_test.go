// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"strings"
	"testing"
	"time"
)

// TestConnectSessionCountsLiveWithoutAllocating: a session's bytes are
// counted as they flow, with no allocation per read or write, and one
// mapping's session stays within the sidecar's budget of 40 series.
func TestConnectSessionCountsLiveWithoutAllocating(t *testing.T) {
	s := RecordConnectOpened("budget", false, time.Millisecond)
	if n := testing.AllocsPerRun(1000, func() { s.In(512); s.Out(512) }); n != 0 {
		t.Fatalf("%v allocations per read and write, want 0", n)
	}
	RecordConnectFailed("budget", "reset", "drain_deadline")
	RecordConnectClosed("budget")

	series := 0
	for key := range scrape(t) {
		if strings.Contains(key, "mapping=budget,") {
			series++ // a histogram's buckets, +Inf, sum and count each
		}
	}
	in := scrape(t)["nfltr_connect_bytes_total{direction=in,mapping=budget,}"]
	if in < 512*1000 {
		t.Fatalf("bytes in %v, want them counted before the session's end", in)
	}
	if series > 40 {
		t.Fatalf("%d series for one mapping, budget 40", series)
	}
}
