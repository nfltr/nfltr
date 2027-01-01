// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"net/http"
	"net/http/pprof"
	"runtime"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/viper"
)

// profileMemRate is a profiled relay's heap sampling: one sample per 16
// KiB allocated on average (Go's default 512 KiB left the few MiB a relay
// held after a load of 400 shares with too few samples to name the sites
// that hold it).
const profileMemRate = 16 << 10

// Metrics is the metrics port's handler in every composition: /metrics,
// and the pprof endpoints with profiling.enabled, the heap then sampled
// every 16 KiB allocated from here on (before the composition serves).
func Metrics() http.Handler { return profiledMetrics(viper.GetBool("profiling.enabled")) }

// profiledMetrics is Metrics with profiling.enabled set to profiled.
func profiledMetrics(profiled bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	if profiled {
		runtime.MemProfileRate = profileMemRate
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}
	return mux
}
