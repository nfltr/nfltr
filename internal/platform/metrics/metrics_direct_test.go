// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"slices"
	"strings"
	"testing"
)

// Path events count punches and fallbacks; synced byte totals add only
// what is new since the source's last sync.
func TestDirectMetrics(t *testing.T) {
	ok0 := directPunches.WithLabelValues("ok", "easy-hard").v.get()
	lost0 := directFallbacks.WithLabelValues("direct_lost").v.get()
	RecordDirectPath("direct", "", "easy-hard")
	RecordDirectPath("relayed", "direct_lost", "")
	RecordDirectPath("relayed", "no_answer", "hard-hard")
	if directPunches.WithLabelValues("ok", "easy-hard").v.get() != ok0+1 || directFallbacks.WithLabelValues("direct_lost").v.get() != lost0+1 {
		t.Fatal("path events not counted")
	}
	b0 := directBytes.WithLabelValues("direct", "sent").v.get()
	src := new(int)
	SyncDirect(src, DirectCounts{DirectSent: 10, Sessions: map[string]int{"direct": 1}})
	SyncDirect(src, DirectCounts{DirectSent: 25, Sessions: map[string]int{"direct": 0}})
	if got := directBytes.WithLabelValues("direct", "sent").v.get() - b0; got != 25 {
		t.Fatalf("direct sent bytes +%v, want +25", got)
	}
	if directSessions.WithLabelValues("direct").v.get() != 0 {
		t.Fatal("sessions gauge not set")
	}
}

// TestDirectPunchNATLabelSixValues: the nat label takes the six pairs
// and nothing else: an unknown or empty pair counts as unknown-unknown,
// and a seventh value fails here.
func TestDirectPunchNATLabelSixValues(t *testing.T) {
	for _, nat := range []string{"easy-easy", "easy-hard", "easy-unknown", "hard-hard", "hard-unknown", "unknown-unknown", "", "hard-easy", "symmetric-cone"} {
		RecordDirectPath("direct", "", nat)
		RecordDirectPath("relayed", "no_answer", nat)
	}
	seen := map[string]bool{}
	directPunches.f.mu.Lock()
	for key := range directPunches.f.series {
		seen[strings.Split(key, "\xff")[1]] = true // labels result, nat
	}
	directPunches.f.mu.Unlock()
	if len(seen) != 6 {
		t.Fatalf("nat label values %v, want the six pairs", seen)
	}
	for v := range seen {
		if !slices.Contains(natPairs, v) {
			t.Fatalf("nat label value %q is not a pair", v)
		}
	}
}
