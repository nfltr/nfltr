// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"bufio"
	"math"
	"strconv"
	"strings"
	"testing"
)

// scrape reads WriteText's series as "name{label=value,...,}" -> value.
func scrape(t *testing.T) map[string]float64 {
	t.Helper()
	var b strings.Builder
	if err := WriteText(&b); err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	sc := bufio.NewScanner(strings.NewReader(b.String()))
	for sc.Scan() {
		ln := sc.Text()
		if strings.HasPrefix(ln, "#") {
			continue
		}
		series, v, ok := strings.Cut(ln, " ")
		if !ok {
			t.Fatalf("line %q: no value", ln)
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			t.Fatalf("line %q: %v", ln, err)
		}
		name, labels, _ := strings.Cut(strings.TrimSuffix(series, "}"), "{")
		key := name + "{"
		for _, l := range strings.Split(labels, ",") {
			if k, v, ok := strings.Cut(l, "="); ok {
				key += k + "=" + strings.Trim(v, `"`) + ","
			}
		}
		out[key+"}"] = f
	}
	return out
}

// TestWriteTextFormat: the text format version 0.0.4 as the Prometheus
// client wrote it: families by name with HELP and TYPE, label pairs by
// label name, series by their values in that order, escaped values,
// cumulative histogram buckets with +Inf, _sum and _count; a family with
// no series is left out.
func TestWriteTextFormat(t *testing.T) {
	t.Parallel()
	var r registry // its own: go test -count runs this again in one process
	c := &CounterVec{r.newFamily("zz", "fmt", "c_total", "A \\ counter\nof things.", "counter", []string{"to", "from"}, nil)}
	c.WithLabelValues("b", `q"\`+"\n").Add(2.5)
	c.WithLabelValues("a", "x").Inc()
	h := &HistogramVec{r.newFamily("zz", "fmt", "h_seconds", "H.", "histogram", []string{"m"}, []float64{0.5, 1})}
	h.WithLabelValues("m1").Observe(0.5)
	h.WithLabelValues("m1").Observe(0.75)
	h.WithLabelValues("m1").Observe(3)
	r.newFamily("zz", "fmt", "empty", "None.", "gauge", []string{"m"}, nil)
	var b strings.Builder
	if err := r.write(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP zz_fmt_c_total A \\ counter\nof things.
# TYPE zz_fmt_c_total counter
zz_fmt_c_total{from="q\"\\\n",to="b"} 2.5
zz_fmt_c_total{from="x",to="a"} 1
# HELP zz_fmt_h_seconds H.
# TYPE zz_fmt_h_seconds histogram
zz_fmt_h_seconds_bucket{m="m1",le="0.5"} 1
zz_fmt_h_seconds_bucket{m="m1",le="1"} 2
zz_fmt_h_seconds_bucket{m="m1",le="+Inf"} 3
zz_fmt_h_seconds_sum{m="m1"} 4.25
zz_fmt_h_seconds_count{m="m1"} 3
`
	if got := b.String(); got != want {
		t.Fatalf("write:\n%s\nwant:\n%s", got, want)
	}
}

// TestSecondsBucketsAsBefore: the buckets are the Prometheus client's
// ExponentialBucketsRange(0.001, 60, 12), the same expression, so the le
// values stay those it wrote. Their last digits differ by platform (arm64
// fuses multiply-adds: 59.99999999999998 there, 60.00000000000007 on amd64),
// so they are compared to 1e-12.
func TestSecondsBucketsAsBefore(t *testing.T) {
	t.Parallel()
	want := []float64{0.001, 0.0027188007834619853, 0.007391877700153506, 0.02009704288243253, 0.05463985593402668, 0.14855488312168177, 0.40389113261833204, 1.0980995277960697, 2.985513856491191, 8.117017412064863, 22.06855329929653, 60}
	if len(SecondsBuckets) != len(want) {
		t.Fatalf("%d buckets, want %d", len(SecondsBuckets), len(want))
	}
	for i, b := range SecondsBuckets {
		if math.Abs(b-want[i]) > 1e-12*want[i] {
			t.Fatalf("bucket %d = %v, want %v", i, b, want[i])
		}
	}
}

// TestWriteTextNeverEmpty: a process that recorded nothing still serves a
// sample (go_goroutines), so an empty scrape is always a failed one.
func TestWriteTextNeverEmpty(t *testing.T) {
	t.Parallel()
	if n := scrape(t)["go_goroutines{}"]; n < 1 {
		t.Fatalf("go_goroutines = %v, want the process's goroutines", n)
	}
}
