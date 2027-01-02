// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package conformance

import (
	"strings"
	"testing"
)

// TestToolParityExpectedFail: no cell carries an expected-fail marker:
// every timed cell is strict, the [org] first byte too (its marker went
// when the cell passed: expectedFail).
func TestToolParityExpectedFail(t *testing.T) {
	slow, even := []float64{0.020, 0.021, 0.022}, []float64{0.010, 0.011, 0.012}
	run := func(cell string, nfltr []float64) []string {
		m := matrix{bench: true}
		for i := range even {
			m.time(cell, "tool", even[i])
			m.time(cell, "nfltr", nfltr[i])
		}
		return m.failures()
	}
	for _, c := range []string{"pipe 64 MiB, direct=off [org] first byte (s)", "pipe 64 MiB, direct=on [org] first byte (s)", "pipe 64 MiB, direct=on [address] first byte (s)", "pipe 64 MiB, direct=off [address] first byte (s)", "pipe 64 MiB, direct=off [org] (s)", "pipe 64 MiB, direct=on [org] after the first byte (s)"} {
		if f := run(c, slow); len(f) != 1 || !strings.Contains(f[0], "nfltr slower") {
			t.Errorf("%s: a slower cell must fail: %v", c, f)
		}
		if f := run(c, even); len(f) != 0 {
			t.Errorf("%s: a cell at parity fails: %v", c, f)
		}
	}
	// make test (no TOOL_PARITY_BENCH): a slower timed cell is reported,
	// not judged (743837bc5's make ci: cp direct=on [address] 0.247 vs
	// 0.151 s beside the other jobs); a sender's RSS still is.
	var m matrix
	for i := range even {
		m.time("cp 64 MiB, direct=on [address] (s)", "tool", even[i])
		m.time("cp 64 MiB, direct=on [address] (s)", "nfltr", slow[i])
		m.time("cp sender max RSS, direct=on (MiB)", "tool", 100)
		m.time("cp sender max RSS, direct=on (MiB)", "nfltr", 200)
	}
	if f := m.failures(); len(f) != 1 || !strings.Contains(f[0], "RSS") {
		t.Errorf("outside the benchmark: want only the RSS cell judged, got %v", f)
	}
}

// TestToolParityBusyRunner: on a busy runner (load per CPU over busyLoad)
// a slower time is no verdict, never green; on an idle one the same times
// are red, and a sender's RSS is red at any load.
func TestToolParityBusyRunner(t *testing.T) {
	// Measured 2026-12-09 at load 10-15 on 16 CPUs.
	pipe := "pipe 64 MiB, direct=on [address] (s)"
	run := func(load float64, cell string, tool, nfltr []float64) []string {
		m := matrix{bench: true}
		m.load = load
		for i := range tool {
			m.time(cell, "tool", tool[i])
			m.time(cell, "nfltr", nfltr[i])
		}
		return m.failures()
	}
	tool, nfltr := []float64{0.20, 0.19, 0.21, 0.20, 0.22}, []float64{0.31, 0.30, 0.33, 0.31, 0.29}
	if f := run(12.0/16, pipe, tool, nfltr); len(f) != 1 || !strings.HasPrefix(f[0], noVerdict) || !strings.Contains(f[0], "run it again alone") || !onlyNoVerdict(f) {
		t.Errorf("busy runner: want one no-verdict failure naming the rerun, got %v", f)
	}
	if f := run(3.0/16, pipe, tool, nfltr); len(f) != 1 || !strings.HasPrefix(f[0], "nfltr slower") || onlyNoVerdict(f) {
		t.Errorf("idle runner: the same times must be red, got %v", f)
	}
	if f := run(12.0/16, pipe, tool, tool); len(f) != 0 {
		t.Errorf("busy runner at parity: want green, got %v", f)
	}
	rss := "cp sender max RSS, direct=on (MiB)"
	if f := run(12.0/16, rss, []float64{100, 100, 100}, []float64{200, 200, 200}); len(f) != 1 || onlyNoVerdict(f) {
		t.Errorf("busy runner: a sender's RSS over the tool's stays red, got %v", f)
	}
	if onlyNoVerdict([]string{noVerdict + ": a", "nfltr lacks: b"}) || onlyNoVerdict(nil) {
		t.Error("a no-verdict beside any other failure, or no failure, must not mark the run no verdict")
	}
}
