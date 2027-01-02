// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"testing"
	"time"
)

// win is n windows of pickWindow at bps bytes a second.
func win(n int, bps int64, limited bool) []goodput {
	ws := make([]goodput, n)
	for i := range ws {
		ws[i] = goodput{bytes: bps * int64(pickWindow/time.Second), dur: pickWindow, limited: limited}
	}
	return ws
}

// TestPickTable: the path choice's rules, each at its edge: the LAN, the
// dwell, the margin, the retry's stricter rule, the backoff, a change, the
// budget's pin, the remaining-time skip and limited windows.
func TestPickTable(t *testing.T) {
	t.Parallel()
	t0 := time.Unix(1e9, 0)
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	const mb = 1 << 20
	base := pickIn{now: at(pickDwell), path: PathDirect, since: t0, direct: win(5, 1*mb, false), relay: win(5, 2*mb, false), remaining: -1}
	with := func(f func(*pickIn)) pickIn { in := base; f(&in); return in }
	for _, c := range []struct {
		name string
		in   pickIn
		v    pickVerdict
		to   string
		eval bool
	}{
		{"relay twice as fast after the dwell", base, pickSwitch, "", true},
		{"inside the dwell", with(func(in *pickIn) { in.now = at(pickDwell - time.Millisecond) }), pickStay, "", false},
		{"lan never evaluated", with(func(in *pickIn) { in.lan = true }), pickStay, "", false},
		{"relay exactly 1.5x", with(func(in *pickIn) { in.relay = win(5, 3*mb, false); in.direct = win(5, 2*mb, false) }), pickSwitch, "", true},
		{"relay 1.49x stays direct", with(func(in *pickIn) { in.relay = win(5, 149*mb/100, false) }), pickStay, "", true},
		{"tie stays direct", with(func(in *pickIn) { in.relay = win(5, 1*mb, false) }), pickStay, "", true},
		{"retry: relay 1.2x goes back", with(func(in *pickIn) { in.retrying = true; in.relay = win(5, 12*mb/10, false) }), pickSwitch, "", true},
		{"retry: direct = relay is kept", with(func(in *pickIn) { in.retrying = true; in.relay = win(5, 1*mb, false) }), pickStay, "", true},
		{"relay unmeasured stays direct", with(func(in *pickIn) { in.relay = nil }), pickStay, "", false},
		{"limited relay windows discarded", with(func(in *pickIn) { in.relay = win(5, 9*mb, true) }), pickStay, "", false},
		{"limited direct windows discarded", with(func(in *pickIn) {
			in.direct = append(win(4, 1*mb, false), win(1, 0, true)...)
		}), pickSwitch, "", true},
		{"a slow disk: both equal, direct wins", with(func(in *pickIn) { in.direct, in.relay = win(5, 1*mb, false), win(5, 1*mb, false) }), pickStay, "", true},
		{"remaining under 10 s at the current rate", with(func(in *pickIn) { in.remaining = 9 * mb }), pickStay, "", false},
		{"remaining over 10 s at the current rate", with(func(in *pickIn) { in.remaining = 11 * mb }), pickSwitch, "", true},
		{"relayed for another reason", with(func(in *pickIn) { in.path = PathRelayed }), pickStay, "", false},
		{"relay route: before the first backoff", with(func(in *pickIn) {
			in.path, in.faster, in.switches, in.now = PathRelayed, true, 1, at(pickRetry[0]-time.Millisecond)
		}), pickStay, "", false},
		{"relay route: first backoff 30 s", with(func(in *pickIn) { in.path, in.faster, in.switches, in.now = PathRelayed, true, 1, at(30*time.Second) }), pickSwitch, "", false},
		{"relay route: second backoff 60 s", with(func(in *pickIn) {
			in.path, in.faster, in.switches, in.retries, in.now = PathRelayed, true, 1, 1, at(59*time.Second)
		}), pickStay, "", false},
		{"relay route: third backoff 120 s", with(func(in *pickIn) {
			in.path, in.faster, in.switches, in.retries, in.now = PathRelayed, true, 1, 2, at(120*time.Second)
		}), pickSwitch, "", false},
		{"relay route: backoffs spent", with(func(in *pickIn) {
			in.path, in.faster, in.switches, in.retries, in.now = PathRelayed, true, 1, 3, at(time.Hour)
		}), pickStay, "", false},
		{"relay route: a network change retries at once", with(func(in *pickIn) {
			in.path, in.faster, in.switches, in.changed, in.now = PathRelayed, true, 1, true, at(time.Second)
		}), pickSwitch, "", false},
		{"relay route: done soon, no retry", with(func(in *pickIn) {
			in.path, in.faster, in.switches, in.changed, in.remaining = PathRelayed, true, 1, true, 5*mb
		}), pickStay, "", false},
		{"budget spent pins the faster relay", with(func(in *pickIn) { in.switches = pickBudget }), pickPin, PathRelayed, false},
		{"budget spent pins direct on a tie", with(func(in *pickIn) { in.switches, in.relay = pickBudget, win(5, 1*mb, false) }), pickPin, PathDirect, false},
		{"budget spent on the relay route", with(func(in *pickIn) { in.path, in.faster, in.switches = PathRelayed, true, pickBudget }), pickPin, PathRelayed, false},
	} {
		got := pick(c.in)
		if got.v != c.v || got.to != c.to || got.evaluated != c.eval {
			t.Errorf("%s: got %+v, want verdict %d to %q evaluated %v", c.name, got, c.v, c.to, c.eval)
		}
	}
}
