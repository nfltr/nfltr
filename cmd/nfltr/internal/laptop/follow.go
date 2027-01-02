// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package laptop

import (
	"os"
	"runtime"
	"sync"
	"time"
)

// A transfer on a slow network keeps many goroutines handing each packet
// batch on, and Go wakes an idle P (a thread) at nearly every hand-over: at
// a phone's Wi-Fi rate that was 40 % of the transfer's CPU, on 8 Ps against
// 1. A Transfer
// lowers GOMAXPROCS to what the process uses, and raises it again as soon
// as that is not plenty, so a fast transfer keeps every core.
const (
	lowerEvery = 500 * time.Millisecond // a lower number is chosen over this long
	raiseEvery = 100 * time.Millisecond // and found too low within this
	silence    = time.Second            // no progress: a file is being checked, or the network is gone (a sender hears of its progress every 250 ms)
	holdFirst  = 2 * time.Second        // after a raise no lower number for this long, then twice that, ...
	holdMost   = time.Minute
)

// spare is how much of its Ps a load may use before it gets them all. A
// transfer on one P was slower from about 0.7 of it on: a packet then waits
// behind a chunk's hash.
const spare = 0.65

// fits is the Ps a load needs, in cores used on cur Ps: most when it needs
// them all. One core's worth on many Ps is about 0.7 on one.
func fits(used float64, cur, most int) int {
	one, two := 0.75, 1.3
	if cur <= 2 { // measured on few Ps, which cost less
		one = 0.55
	}
	switch {
	case used < one:
		return 1
	case used < two:
		return min(2, most)
	}
	return most
}

// load decides a transfer's Ps from the CPU time it is shown (no clock, no
// process state: TestLoad*).
type load struct {
	most, cur int
	short     window // raiseEvery's
	long      window // lowerEvery's
	hold      time.Duration
	until     time.Time // the last raise holds: no lower number before
}

type window struct {
	t0 time.Time
	c0 time.Duration
}

// used is the cores used since the window began, once it is d long; the
// next one begins.
func (w *window) used(now time.Time, cpu, d time.Duration) (cores float64, ok bool) {
	took := now.Sub(w.t0)
	if took < d {
		return 0, false
	}
	cores = float64(cpu-w.c0) / float64(took)
	*w = window{now, cpu}
	return cores, true
}

func newLoad(most int, now time.Time, cpu time.Duration) load {
	return load{most: most, cur: most, short: window{now, cpu}, long: window{now, cpu}}
}

// at is the Ps from now on, cpu the process's CPU time so far.
func (l *load) at(now time.Time, cpu time.Duration) int {
	if used, ok := l.short.used(now, cpu, raiseEvery); ok && l.cur < l.most && used > spare*float64(l.cur) {
		l.hold = min(max(2*l.hold, holdFirst), holdMost)
		l.until = now.Add(l.hold)
		l.full(now, cpu)
	}
	if used, ok := l.long.used(now, cpu, lowerEvery); ok && !now.Before(l.until) {
		l.cur = min(l.cur, fits(used, l.cur, l.most))
	}
	return l.cur
}

// full puts every P back: the load is more than fits, or not known.
func (l *load) full(now time.Time, cpu time.Duration) {
	l.cur, l.short, l.long = l.most, window{now, cpu}, window{now, cpu}
}

// Transfer keeps GOMAXPROCS at what one transfer uses, from Follow to End.
// Its methods are safe for concurrent use; a nil Transfer does nothing.
type Transfer struct {
	l      load
	quiet  *time.Timer // puts every P back when progress stops
	moving bool        // false: waiting for the other side, whose idle time says nothing of the load
	ended  bool
}

// following is the process's: GOMAXPROCS is one number, so only a transfer
// alone lowers it.
var following struct {
	sync.Mutex
	active int
	low    *Transfer // whose lower number is set
	was    int       // GOMAXPROCS without it
}

// Follow starts to follow a transfer's load; nil where there is nothing to
// lower or no CPU time to read, or an explicit GOMAXPROCS is set.
func Follow() *Transfer {
	most := runtime.GOMAXPROCS(0)
	cpu, ok := cpuTime()
	following.Lock()
	defer following.Unlock()
	if following.low != nil {
		most = following.was
	}
	if !ok || most < 2 || os.Getenv("GOMAXPROCS") != "" {
		return nil
	}
	if following.active++; following.active == 2 && following.low != nil {
		following.low.restore()
	}
	t := &Transfer{l: newLoad(most, time.Now(), cpu)}
	t.quiet = time.AfterFunc(silence, t.rest)
	return t
}

// Moved is called at each progress of the transfer.
func (t *Transfer) Moved() {
	if t == nil {
		return
	}
	following.Lock()
	defer following.Unlock()
	if t.ended {
		return
	}
	t.quiet.Reset(silence)
	now := time.Now()
	if t.moving && now.Sub(t.l.short.t0) < raiseEvery {
		return
	}
	cpu, _ := cpuTime()
	if !t.moving || following.active > 1 {
		t.moving = true
		t.l.full(now, cpu)
		return
	}
	switch n := t.l.at(now, cpu); {
	case n == t.l.most:
		t.restore()
	case following.low == nil:
		following.low, following.was = t, runtime.GOMAXPROCS(n)
	case runtime.GOMAXPROCS(0) != n:
		runtime.GOMAXPROCS(n)
	}
}

// rest is a transfer gone silent.
func (t *Transfer) rest() {
	following.Lock()
	defer following.Unlock()
	if t.ended {
		return
	}
	t.moving = false
	t.restore()
}

// restore puts back what t lowered (under following).
func (t *Transfer) restore() {
	if following.low != t {
		return
	}
	following.low = nil
	if following.was == runtime.NumCPU() {
		runtime.SetDefaultGOMAXPROCS() // the runtime's own again, which it updates
	} else {
		runtime.GOMAXPROCS(following.was)
	}
}

// End puts GOMAXPROCS back. A transfer whose bytes are all here ends before
// its files are checked and put in place, which every core does.
func (t *Transfer) End() {
	if t == nil {
		return
	}
	following.Lock()
	defer following.Unlock()
	if t.ended {
		return
	}
	t.ended = true
	t.quiet.Stop()
	t.restore()
	following.active--
}
