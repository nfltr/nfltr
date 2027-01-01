// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// platform is the kind of app the end-of-share report names: the build's
// (android, ios, web), else cli unless SetPlatform said desktop.
var platform = func() string {
	switch runtime.GOOS {
	case "android", "ios":
		return runtime.GOOS
	case "js":
		return "web"
	}
	return "cli"
}()

// SetPlatform names the kind of app the end-of-share report gives the
// relay ("desktop": the desktop app); call it before the first share.
func SetPlatform(p string) { platform = p }

// reportWait bounds the end-of-share report's send: it is best effort and
// never holds a share's end longer.
const reportWait = time.Second

// minWindow is the shortest time on a path whose speed a report gives;
// a shorter one is not measured (0).
const minWindow = time.Second

// travel is one side's record of how its share's bytes travelled, for
// the end-of-share report (anonshare.Report) and the path line's final
// reason. Safe for concurrent use.
type travel struct {
	mu        sync.Mutex
	relayOnly bool
	path      string // a direct reason while direct, "" relayed
	reason    string // the relayed path's reason once known ("" none)
	wasDirect bool
	decided   bool // a direct path formed, or one was refused with a reason
	faster    bool // on the relay route because it measured faster
	switches  int  // voluntary switches: to the faster relay route, and back to direct from it
	since     time.Time
	at, n     int64            // the bytes when the path began, and so far
	bytes     [2]int64         // per path (0 direct, 1 relay), finished windows
	dur       [2]time.Duration // their time
	said      atomic.Bool      // report ran
	sent      chan struct{}    // closed once the report went (or failed)
	started   atomic.Bool      // goReport ran
	used      atomic.Bool      // the report says so (anonshare.Report.Used)
}

// direct: the path now is not the relay's.
func (t *travel) direct() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.path != ""
}

func newTravel(relayOnly bool) *travel {
	return &travel{relayOnly: relayOnly, decided: relayOnly, since: time.Now(), sent: make(chan struct{})}
}

// start begins the first path's window: the transfer was accepted.
func (t *travel) start() {
	t.mu.Lock()
	t.since = time.Now()
	t.mu.Unlock()
}

// moved is the transfer's bytes so far.
func (t *travel) moved(n int64) {
	t.mu.Lock()
	t.n = max(t.n, n)
	t.mu.Unlock()
}

// on is a path change: direct (path its direct reason) or relayed (why
// one of the report's reasons, "" not known).
func (t *travel) on(path, why string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.window()
	if path != "" {
		if t.faster {
			t.faster, t.switches = false, t.switches+1
		}
		t.path, t.wasDirect, t.decided = path, true, true
		return
	}
	if why == ReasonRelayFaster && !t.faster && t.path != "" {
		t.faster, t.switches = true, t.switches+1
	}
	t.path = ""
	if why != "" {
		t.reason, t.decided = why, true
	}
}

// window closes the current path's window. t.mu held.
func (t *travel) window() {
	now, i := time.Now(), 1
	if t.path != "" {
		i = 0
	}
	t.bytes[i] += t.n - t.at
	t.dur[i] += now.Sub(t.since)
	t.at, t.since = t.n, now
}

// final is the report of the bytes' path so far.
func (t *travel) final() anonshare.Report {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.window()
	r := anonshare.Report{Platform: platform, Path: "relay", Reason: anonshare.ReportNone, Switches: t.switches}
	switch {
	case t.path == ReasonPunched: // the relay's own count: off its relayed leg, across the internet
		r.Path = ReasonDirectInternet
	case t.path != "":
		r.Path = t.path
	case t.relayOnly:
		r.Reason = ReasonRelayOnly
	case t.reason != "":
		r.Reason = t.reason
	case t.wasDirect:
		r.Reason = ReasonDirectLost
	case !t.decided:
		r.Reason = ReasonFinishedEarly
	default:
		r.Reason = ReasonNoRoute
	}
	bps := func(i int) int64 {
		if t.dur[i] < minWindow || t.bytes[i] <= 0 {
			return 0
		}
		return int64(float64(t.bytes[i]) / t.dur[i].Seconds())
	}
	r.DirectBps, r.RelayBps = bps(0), bps(1)
	return r
}

// report sends the final report once on mb (best effort, within
// reportWait) and tells onPath a finished-early end, which the path line
// shows instead of a bare relayed. Each call returns once it has gone.
func (t *travel) report(ctx context.Context, mb box, onPath PathFunc) {
	if t.said.Swap(true) { // no sync.Once: its second caller stops a test bubble's clock
		<-t.sent
		return
	}
	defer close(t.sent)
	r := t.final()
	r.Used = t.used.Load()
	if r.Reason == ReasonFinishedEarly && onPath != nil {
		onPath(false, ReasonFinishedEarly)
	}
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), reportWait)
	defer cancel()
	_ = mb.Report(c, r)
}

// goReport is report on its own goroutine (from a callback that must not
// wait); wait waits for it.
func (t *travel) goReport(ctx context.Context, mb box, onPath PathFunc) {
	t.started.Store(true)
	go t.report(ctx, mb, onPath)
}

// wait returns once a report goReport started has gone (within
// reportWait).
func (t *travel) wait() {
	if t.started.Load() {
		<-t.sent
	}
}

// relayedWhy is an nf1 path event's relayed reason as the report says it
// ("" for one that names no cause: the relayed stream renewed).
func relayedWhy(reason string) string {
	switch reason {
	case agent.ReasonOff, agent.ReasonWithheld:
		return ReasonPeerRelayOnly
	case agent.ReasonNoQAD, agent.ReasonNoAnswer, agent.ReasonRefusedCert, agent.ReasonRefusedToken:
		return ReasonNoRoute
	case agent.ReasonDirectLost:
		return ReasonDirectLost
	case agent.ReasonRelayFaster:
		return ReasonRelayFaster
	}
	return ""
}
