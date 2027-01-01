// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package laptop

import (
	"math"
	"runtime"
	"testing"
	"time"
)

// machine runs a load as a transfer needing `need` cores' worth of work on
// one P would: more Ps cost more for the same work, and it gets at most
// the Ps it has.
type machine struct {
	l    load
	now  time.Time
	cpu  time.Duration
	lost time.Duration // work not done for want of Ps, in CPU time
	sets int
}

func newMachine(most int) *machine {
	t0 := time.Unix(1, 0)
	return &machine{l: newLoad(most, t0, 0), now: t0}
}

func (m *machine) run(d time.Duration, need float64) {
	const step = 10 * time.Millisecond
	for end := m.now.Add(d); m.now.Before(end); {
		cost := need * (1 + 0.2*math.Log2(float64(m.l.cur)))
		got := min(cost, float64(m.l.cur))
		m.lost += time.Duration((cost - got) / cost * need * float64(step))
		m.cpu += time.Duration(got * float64(step))
		m.now = m.now.Add(step)
		was := m.l.cur
		if m.l.at(m.now, m.cpu) != was {
			m.sets++
		}
	}
}

// TestLoadFits: a slow transfer's load ends on the Ps that carry it, and a
// load over that keeps them all.
func TestLoadFits(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		need float64
		most int
		want int
	}{{0.05, 8, 1}, {0.45, 8, 1}, {0.75, 8, 2}, {2, 8, 8}, {6, 8, 8}, {0.4, 2, 1}, {1.5, 2, 2}} {
		m := newMachine(c.most)
		m.run(3*time.Second, c.need)
		if m.l.cur != c.want {
			t.Errorf("a load of %.2f cores on %d Ps: %d Ps, want %d", c.need, c.most, m.l.cur, c.want)
		}
	}
}

// TestLoadKeepsAFastTransferWhole: a load that needs the cores never
// loses one, from its first byte.
func TestLoadKeepsAFastTransferWhole(t *testing.T) {
	t.Parallel()
	m := newMachine(8)
	m.run(10*time.Second, 3)
	if m.sets != 0 || m.lost > 0 {
		t.Errorf("a fast transfer: %d changes, %v of work late; want none", m.sets, m.lost)
	}
}

// TestLoadRaisesAtOnce: a slow transfer that turns fast has every P within
// two short windows.
func TestLoadRaisesAtOnce(t *testing.T) {
	t.Parallel()
	m := newMachine(8)
	m.run(3*time.Second, 0.4)
	if m.l.cur != 1 {
		t.Fatalf("%d Ps for a slow transfer, want 1", m.l.cur)
	}
	m.run(2*raiseEvery, 3)
	if m.l.cur != 8 {
		t.Errorf("%d Ps %v after the network got fast, want 8", m.l.cur, 2*raiseEvery)
	}
}

// TestLoadDoesNotFlap: a load that looks low on many Ps and is too much
// for few is tried less and less often.
func TestLoadDoesNotFlap(t *testing.T) {
	t.Parallel()
	m := newMachine(8)
	for range 600 { // a minute of 0.1 s bursts: 5 cores, then none
		m.run(raiseEvery/5, 5)
		m.run(raiseEvery*4/5, 0)
	}
	if m.sets > 14 {
		t.Errorf("%d changes in a minute, want at most 14", m.sets)
	}
}

func setPs(t *testing.T, n int) {
	t.Helper()
	t.Setenv("GOMAXPROCS", "")
	was := runtime.GOMAXPROCS(n)
	t.Cleanup(func() { runtime.GOMAXPROCS(was) })
}

func wantPs(t *testing.T, when string, want int) {
	t.Helper()
	if n := runtime.GOMAXPROCS(0); n != want {
		t.Errorf("%s: GOMAXPROCS %d, want %d", when, n, want)
	}
}

// lower makes tr's transfer look slow for a long window.
func lower(tr *Transfer) {
	tr.Moved()
	idle(tr)
	tr.Moved()
}

// idle is an hour in which nothing happened.
func idle(tr *Transfer) {
	following.Lock()
	tr.l.short.t0 = tr.l.short.t0.Add(-time.Hour)
	tr.l.long.t0 = tr.l.long.t0.Add(-time.Hour)
	following.Unlock()
}

// TestFollowStartsWhole: a wait for the other side is not a slow transfer.
// The first bytes, at the start and after a silence, come with every P.
func TestFollowStartsWhole(t *testing.T) {
	//serial: it sets the process's GOMAXPROCS
	const most = 5
	setPs(t, most)
	tr := Follow()
	defer tr.End()
	idle(tr)
	tr.Moved()
	wantPs(t, "the first bytes, an hour after the start", most)
	tr.rest()
	idle(tr)
	tr.Moved()
	wantPs(t, "the first bytes after a silence", most)
	lower(tr)
	wantPs(t, "a slow transfer", 1)
}

// TestFollowGivesBack: every way a transfer stops needing the lower number
// puts GOMAXPROCS back: its end, a silence, a second transfer beside it.
func TestFollowGivesBack(t *testing.T) {
	//serial: it sets the process's GOMAXPROCS
	const most = 5 // no machine's own number
	for name, stop := range map[string]func(*Transfer){
		"end":     (*Transfer).End,
		"silence": (*Transfer).rest,
		"a second transfer": func(*Transfer) {
			b := Follow()
			lower(b) // two at once: neither lowers it
			b.End()
		},
	} {
		t.Run(name, func(t *testing.T) {
			setPs(t, most)
			tr := Follow()
			defer tr.End()
			wantPs(t, "at the start", most)
			lower(tr)
			wantPs(t, "a slow transfer", 1)
			stop(tr)
			wantPs(t, "after "+name, most)
			tr.End()
			tr.End()
			tr.Moved()
			wantPs(t, "after the end", most)
			if following.active != 0 || following.low != nil {
				t.Errorf("%d transfers left", following.active)
			}
		})
	}
}

// TestFollowRespectsGOMAXPROCS: an explicit GOMAXPROCS wins.
func TestFollowRespectsGOMAXPROCS(t *testing.T) {
	//serial: it sets the process's environment
	setPs(t, 5)
	t.Setenv("GOMAXPROCS", "5")
	tr := Follow()
	if tr != nil {
		t.Error("a transfer follows its load under an explicit GOMAXPROCS")
	}
	tr.Moved()
	tr.End()
}

// TestCPUTime: the process's CPU time is read here, and grows with work.
func TestCPUTime(t *testing.T) {
	t.Parallel()
	a, ok := cpuTime()
	if !ok {
		t.Fatal("no CPU time")
	}
	for b, n := a, 0; b-a < 10*time.Millisecond; b, _ = cpuTime() {
		if n++; n > 1e9 {
			t.Fatal("CPU time does not grow")
		}
	}
}
