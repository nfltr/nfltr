// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"runtime"
	"testing"

	"github.com/spf13/viper"
)

// TestMetricsProfiledHeapRate: a relay with profiling.enabled samples its
// heap at profileMemRate, one without keeps Go's default.
func TestMetricsProfiledHeapRate(t *testing.T) {
	//serial: runtime.MemProfileRate, what Metrics sets and this asserts, is process-global
	defer func(r int) { runtime.MemProfileRate = r }(runtime.MemProfileRate)
	defer viper.Set("profiling.enabled", viper.GetBool("profiling.enabled"))
	def := runtime.MemProfileRate
	viper.Set("profiling.enabled", false)
	Metrics()
	if runtime.MemProfileRate != def {
		t.Fatalf("without profiling the heap is sampled every %d bytes, want Go's %d", runtime.MemProfileRate, def)
	}
	viper.Set("profiling.enabled", true)
	Metrics()
	if runtime.MemProfileRate != profileMemRate {
		t.Fatalf("a profiled relay samples its heap every %d bytes, want %d", runtime.MemProfileRate, profileMemRate)
	}
}
