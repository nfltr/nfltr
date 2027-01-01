// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package metrics holds the metrics nfltr's commands record: the agent
// link's, direct paths' and the connect sidecar's (metrics_connect.go),
// served as Prometheus text (WriteText) on a status endpoint's /metrics.
// The relay keeps its own metrics package (relaycore/platform/metrics);
// they share no names.
//
// It is not the Prometheus client library: every nfltr process, a pipe's
// as much as an agent's, runs the initialisers of what nfltr links, and
// that library's (its Go and process collectors, procfs, expvar) cost
// each nfltr pipe 1 to 3 ms of its time to first byte on a CI runner, for
// 15 families only the long-running commands serve. This is counters,
// gauges and histograms with labels, in the text format version 0.0.4.
package metrics

import (
	"bufio"
	"io"
	"math"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// SecondsBuckets is this repository's one bucket list in seconds: 1 ms to
// 60 s, 12 exponential buckets.
var SecondsBuckets = exponentialBucketsRange(0.001, 60, 12)

// exponentialBucketsRange is count buckets from lo to hi, each the one
// before times the same factor (the Prometheus client's
// ExponentialBucketsRange, so the le values stay those it wrote).
func exponentialBucketsRange(lo, hi float64, count int) []float64 {
	growth := math.Pow(hi/lo, 1.0/float64(count-1))
	b := make([]float64, count)
	for i := range b {
		b[i] = lo * math.Pow(growth, float64(i))
	}
	return b
}

// goroutines is the one Go runtime family nfltr serves (the Prometheus
// client's go_goroutines): with it a scrape always holds a sample, and the
// harnesses' reader  tells an empty scrape, a
// failed one, from a counter not yet used.
var goroutines = NewDesc("go_goroutines", "Number of goroutines that currently exist.", nil, "gauge")

func init() {
	collect(func(emit func(*Desc, float64, ...string)) { emit(goroutines, float64(runtime.NumGoroutine())) })
}

// TextContentType is WriteText's Content-Type.
const TextContentType = "text/plain; version=0.0.4; charset=utf-8"

// CounterOpts name a counter family (Namespace_Subsystem_Name) and say
// what it counts; GaugeOpts and HistogramOpts the same (the metrics
// reference is generated from these literals: cmd/tools/docs-ref).
type CounterOpts struct{ Namespace, Subsystem, Name, Help string }

// GaugeOpts name a gauge family.
type GaugeOpts struct{ Namespace, Subsystem, Name, Help string }

// HistogramOpts name a histogram family and its buckets' upper bounds.
type HistogramOpts struct {
	Namespace, Subsystem, Name, Help string
	Buckets                          []float64
}

// registry holds families, and the collectors whose series are read at
// each write.
type registry struct {
	mu         sync.Mutex
	families   []*family
	collectors []func(emit func(*Desc, float64, ...string))
}

// process is the process's registry, the one WriteText writes.
var process registry

// family is one metric family and its series by label values.
type family struct {
	name, help, kind string
	labels           []string
	buckets          []float64 // a histogram's
	mu               sync.Mutex
	series           map[string]any // label values joined by "\xff": *Counter, *Gauge or *Histogram
}

func (r *registry) newFamily(ns, sub, name, help, kind string, labels []string, buckets []float64) *family {
	f := &family{name: fqName(ns, sub, name), help: help, kind: kind, labels: labels, buckets: buckets}
	r.mu.Lock()
	r.families = append(r.families, f)
	r.mu.Unlock()
	return f
}

func fqName(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	return strings.Join(nonEmpty, "_")
}

// with is the series of the label values lvs, made by mk the first time.
func (f *family) with(lvs []string, mk func() any) any {
	if len(lvs) != len(f.labels) {
		panic("metrics: " + f.name + " has " + strconv.Itoa(len(f.labels)) + " labels, given " + strconv.Itoa(len(lvs)))
	}
	key := strings.Join(lvs, "\xff")
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.series[key]; ok {
		return s
	}
	if f.series == nil {
		f.series = map[string]any{}
	}
	s := mk()
	f.series[key] = s
	return s
}

// value is a float64 changed atomically.
type value struct{ bits atomic.Uint64 }

func (v *value) add(d float64) {
	for {
		old := v.bits.Load()
		if v.bits.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+d)) {
			return
		}
	}
}

func (v *value) get() float64 { return math.Float64frombits(v.bits.Load()) }

// Counter is a series that only goes up.
type Counter struct{ v value }

// Inc adds 1.
func (c *Counter) Inc() { c.v.add(1) }

// Add adds d (>= 0).
func (c *Counter) Add(d float64) { c.v.add(d) }

// Gauge is a series that goes up and down.
type Gauge struct{ v value }

// Set sets the gauge to x.
func (g *Gauge) Set(x float64) { g.v.bits.Store(math.Float64bits(x)) }

// Inc adds 1.
func (g *Gauge) Inc() { g.v.add(1) }

// Dec subtracts 1.
func (g *Gauge) Dec() { g.v.add(-1) }

// Histogram counts observations by bucket, with their sum.
type Histogram struct {
	upper  []float64
	mu     sync.Mutex
	counts []uint64 // per bucket, not cumulative; the last: above every bound
	sum    float64
}

// Observe counts x in the first bucket whose upper bound is >= x.
func (h *Histogram) Observe(x float64) {
	i := sort.SearchFloat64s(h.upper, x)
	h.mu.Lock()
	h.counts[i]++
	h.sum += x
	h.mu.Unlock()
}

// CounterVec is a counter family with labels.
type CounterVec struct{ f *family }

// newCounterVec registers a counter family with labels.
func newCounterVec(o CounterOpts, labels []string) *CounterVec {
	return &CounterVec{process.newFamily(o.Namespace, o.Subsystem, o.Name, o.Help, "counter", labels, nil)}
}

// WithLabelValues is the counter of the label values lvs, in the labels' order.
func (v *CounterVec) WithLabelValues(lvs ...string) *Counter {
	return v.f.with(lvs, func() any { return new(Counter) }).(*Counter)
}

// GaugeVec is a gauge family with labels.
type GaugeVec struct{ f *family }

// newGaugeVec registers a gauge family with labels.
func newGaugeVec(o GaugeOpts, labels []string) *GaugeVec {
	return &GaugeVec{process.newFamily(o.Namespace, o.Subsystem, o.Name, o.Help, "gauge", labels, nil)}
}

// WithLabelValues is the gauge of the label values lvs.
func (v *GaugeVec) WithLabelValues(lvs ...string) *Gauge {
	return v.f.with(lvs, func() any { return new(Gauge) }).(*Gauge)
}

// HistogramVec is a histogram family with labels.
type HistogramVec struct{ f *family }

// newHistogramVec registers a histogram family with labels.
func newHistogramVec(o HistogramOpts, labels []string) *HistogramVec {
	return &HistogramVec{process.newFamily(o.Namespace, o.Subsystem, o.Name, o.Help, "histogram", labels, o.Buckets)}
}

// WithLabelValues is the histogram of the label values lvs.
func (v *HistogramVec) WithLabelValues(lvs ...string) *Histogram {
	return v.f.with(lvs, func() any {
		return &Histogram{upper: v.f.buckets, counts: make([]uint64, len(v.f.buckets)+1)}
	}).(*Histogram)
}

// Desc is a family whose series a collector computes at each WriteText.
type Desc struct{ f *family }

// NewDesc registers a computed family of kind (counter, gauge) for a
// collector (collect), which emits its series at each WriteText.
func NewDesc(name, help string, labels []string, kind string) *Desc {
	return &Desc{process.newFamily("", "", name, help, kind, labels, nil)}
}

// collect adds a collector: at each WriteText it emits its families'
// series (Desc, value, label values in the Desc's labels' order).
func collect(c func(emit func(*Desc, float64, ...string))) {
	process.mu.Lock()
	process.collectors = append(process.collectors, c)
	process.mu.Unlock()
}

// line is one series of a family as WriteText writes it.
type line struct {
	lvs []string
	s   any // *Counter, *Gauge, *Histogram, or float64 (a collector's)
}

// WriteText writes every family with a series as Prometheus text
// (version 0.0.4) as the Prometheus client wrote it: families by name,
// label pairs by label name, series by their values in that order.
func WriteText(w io.Writer) error { return process.write(w) }

func (r *registry) write(w io.Writer) error {
	r.mu.Lock()
	fams := slices.Clone(r.families)
	cols := slices.Clone(r.collectors)
	r.mu.Unlock()
	computed := map[*family][]line{}
	for _, c := range cols {
		c(func(d *Desc, v float64, lvs ...string) {
			computed[d.f] = append(computed[d.f], line{lvs: slices.Clone(lvs), s: v})
		})
	}
	sort.Slice(fams, func(i, j int) bool { return fams[i].name < fams[j].name })
	bw := bufio.NewWriter(w)
	for _, f := range fams {
		lines := computed[f]
		f.mu.Lock()
		for key, s := range f.series {
			lines = append(lines, line{lvs: strings.Split(key, "\xff"), s: s})
		}
		f.mu.Unlock()
		if len(lines) == 0 {
			continue
		}
		f.write(bw, lines)
	}
	return bw.Flush()
}

func (f *family) write(w *bufio.Writer, lines []line) {
	_, _ = w.WriteString("# HELP " + f.name + " " + helpEscaper.Replace(f.help) + "\n# TYPE " + f.name + " " + f.kind + "\n")
	order := make([]int, len(f.labels)) // the labels by name
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return f.labels[order[i]] < f.labels[order[j]] })
	sort.Slice(lines, func(i, j int) bool {
		for _, k := range order {
			if a, b := lines[i].lvs[k], lines[j].lvs[k]; a != b {
				return a < b
			}
		}
		return false
	})
	sample := func(suffix string, lvs []string, le, v string) {
		_, _ = w.WriteString(f.name + suffix)
		if len(lvs) > 0 || le != "" {
			sep := "{"
			for _, i := range order {
				_, _ = w.WriteString(sep + f.labels[i] + `="` + labelEscaper.Replace(lvs[i]) + `"`)
				sep = ","
			}
			if le != "" {
				_, _ = w.WriteString(sep + `le="` + le + `"`)
			}
			_, _ = w.WriteString("}")
		}
		_, _ = w.WriteString(" " + v + "\n")
	}
	for _, l := range lines {
		switch s := l.s.(type) {
		case float64:
			sample("", l.lvs, "", formatFloat(s))
		case *Counter:
			sample("", l.lvs, "", formatFloat(s.v.get()))
		case *Gauge:
			sample("", l.lvs, "", formatFloat(s.v.get()))
		case *Histogram:
			s.mu.Lock()
			counts, sum := slices.Clone(s.counts), s.sum
			s.mu.Unlock()
			var cum uint64
			for i, upper := range s.upper {
				cum += counts[i]
				sample("_bucket", l.lvs, formatFloat(upper), strconv.FormatUint(cum, 10))
			}
			cum += counts[len(s.upper)]
			sample("_bucket", l.lvs, "+Inf", strconv.FormatUint(cum, 10))
			sample("_sum", l.lvs, "", formatFloat(sum))
			sample("_count", l.lvs, "", strconv.FormatUint(cum, 10))
		}
	}
}

var (
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)

func formatFloat(f float64) string {
	switch {
	case math.IsInf(f, +1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}
