// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import "time"

// Path choice for a transfer that knows how many bytes it has left
// (DirectClientConfig.Remaining): direct as often as possible, the relay
// route only when it is clearly faster. A LAN path is always kept. Other
// direct paths are compared after a dwell: the share moves back to the
// relay route only when the relay's goodput is at least pickMargin times
// the direct one's (a tie, or anything inside the margin, stays direct).
// On the relay route by this rule, direct is tried again on a network or
// candidate change and after each pickRetry wait, and kept as soon as it
// is at least as fast as the relay. At most pickBudget voluntary switches
// per share, then the faster measured carrier is pinned. The relay route
// is one carrier: the mesh decides one relay or a chain.
const (
	pickWindow = 2 * time.Second  // one goodput window
	pickDwell  = 10 * time.Second // on direct this long before it is compared
	pickMargin = 1.5              // the relay must be this many times faster
	pickBudget = 3                // voluntary switches per share, then pinned
	pickSkip   = 10 * time.Second // remaining bytes this quick at the current rate: no evaluation
	pickKeep   = 5                // windows kept per path (pickDwell of them)
	// pickMinBytes: a window carrying less is source-limited (an idle or
	// trickling sender), never a path's measure
	pickMinBytes = 64 << 10
	// pickBusy: a window whose reader waited for bytes less than this
	// share of it had the receiver as its bottleneck (a slow disk)
	pickBusy = 0.05
)

// pickRetry is the wait on the relay route before each retry of direct.
var pickRetry = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute}

// goodput is one window on one path: the bytes its receiver took (what
// its acknowledgements cover) in dur; limited when the sender was
// source-limited or the receiver was the bottleneck (never compared).
type goodput struct {
	bytes   int64
	dur     time.Duration
	limited bool
}

// rate is the bytes per second of ws's windows that are not limited (0:
// none).
func rate(ws []goodput) float64 {
	var b int64
	var d time.Duration
	for _, w := range ws {
		if !w.limited {
			b, d = b+w.bytes, d+w.dur
		}
	}
	if d <= 0 {
		return 0
	}
	return float64(b) / d.Seconds()
}

// pickIn is everything a path choice reads; the clock is now.
type pickIn struct {
	now   time.Time
	path  string    // the carrying path: PathDirect or PathRelayed
	since time.Time // since when it carries (the dwell, a retry's wait)
	lan   bool      // the direct path is a LAN's (direct-lan, or both peers behind one public address)
	// direct, relay: each path's windows of its latest stint, oldest
	// first (every share starts relayed: the relay's are measured on the
	// payload before the upgrade)
	direct, relay []goodput
	remaining     int64 // bytes left to move; < 0 not known
	switches      int   // voluntary switches so far
	retries       int   // retries of direct since the rule chose the relay
	faster        bool  // on the relay route by this rule (else a relayed path is not this rule's)
	retrying      bool  // on direct by a retry: kept only while direct >= relay
	changed       bool  // a network or candidate change since the last choice
}

// pickVerdict is what a path choice says.
type pickVerdict int

const (
	pickStay   pickVerdict = iota // keep the carrying path
	pickSwitch                    // move to the other path
	pickPin                       // carry on the faster measured path (to) from now on, never evaluated again
)

// pickOut is a path choice's verdict; to is the path a pin keeps.
type pickOut struct {
	v         pickVerdict
	to        string
	evaluated bool // the goodputs were compared (a LAN, a dwell, a skip compare none)
}

// pick is the path choice: a pure function of in.
func pick(in pickIn) pickOut {
	stay := pickOut{v: pickStay}
	if in.lan && in.path == PathDirect {
		return stay // a LAN path is never evaluated
	}
	if in.path == PathRelayed && !in.faster {
		return stay // relayed for another reason: direct is tried as always
	}
	d, r := rate(in.direct), rate(in.relay)
	if in.switches >= pickBudget {
		to := PathDirect
		if r > d {
			to = PathRelayed
		}
		return pickOut{v: pickPin, to: to}
	}
	cur := d
	if in.path == PathRelayed {
		cur = r
	}
	if in.remaining >= 0 && cur > 0 && float64(in.remaining)/cur < pickSkip.Seconds() {
		return stay // done soon whatever the path
	}
	if in.path == PathRelayed {
		if in.changed {
			return pickOut{v: pickSwitch}
		}
		if in.retries < len(pickRetry) && !in.now.Before(in.since.Add(pickRetry[in.retries])) {
			return pickOut{v: pickSwitch}
		}
		return stay
	}
	if in.now.Sub(in.since) < pickDwell || d == 0 || r == 0 {
		return stay
	}
	out := pickOut{v: pickStay, evaluated: true}
	if in.retrying && r > d || !in.retrying && r >= pickMargin*d {
		out.v = pickSwitch
	}
	return out
}
