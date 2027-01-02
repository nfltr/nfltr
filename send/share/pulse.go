// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// StallAfter is how long a transfer's sessions may all stand still before
// the stall is told (Pulse).
const StallAfter = 15 * time.Second

// RelayHeard is how lately the share's relay must have been heard for
// this device's network to count as working (Pulse.Relay): the relay
// writes to a share's connection at least every 15 s.
const RelayHeard = 20 * time.Second

// Stall is what a Pulse tells of its transfer.
type Stall int

const (
	// Moving: a session made progress (after a stall: resumed).
	Moving Stall = iota
	// NetworkStalled: no session made progress for StallAfter and the
	// relay was not heard for RelayHeard: this device's network answers
	// nothing. Without a relay to hear (Relay not called), every stall.
	NetworkStalled
	// PeerStalled: no session made progress for StallAfter while the
	// relay is heard: this device's network works, the other device
	// answers nothing.
	PeerStalled
)

// pulseTick is how often a Pulse whose sessions stand still looks at
// the relay again.
const pulseTick = time.Second

// Pulse tells a transfer's stalls and resumes. The transfer's sessions,
// on whichever path each runs, note their progress into it (WatchPulse):
// a read that returned bytes or a write that handed bytes on, which a
// session's flow control takes only as the peer acknowledges them (a
// write that failed is none, whatever it counts: handed), and so does an
// answer of the other device to an ask (Ask). While
// it runs (Start to Stop), StallAfter with no progress on any session is
// a stall, and the relay says whose (Relay): heard since the last
// progress and within RelayHeard, it is the other device's (PeerStalled,
// told at StallAfter); not heard for RelayHeard, this device's
// (NetworkStalled, told StallAfter to RelayHeard after the last
// progress). While the stall stands, the one replaces the other as the
// relay falls silent or is heard again for StallAfter. The next progress
// tells Moving. Telling ends nothing: the sessions' own bounds (Watch)
// and whoever opens them go on as before.
//
// The calls of told come one at a time, never the same word twice in a
// row, from a timer's goroutine or from the read or write that made the
// progress: told returns soon and calls nothing of the Pulse.
type Pulse struct {
	told  func(Stall)
	heard func() time.Time // when the relay was last heard (nil: no relay to hear)
	last  atomic.Int64     // the last progress (UnixNano)
	work  atomic.Int64     // the last Work (UnixNano; 0: none)
	// slow: a stall is being judged or stands, so the next progress takes
	// mu and tells Moving; else Note is two atomic operations.
	slow  atomic.Bool
	mu    sync.Mutex
	t     *time.Timer
	on    bool      // Start came, Stop not yet
	state Stall     // what was last told
	mute  bool      // the other device answers no ask (Ask): bytes that come were sent before it stopped, and are no progress
	down  bool      // the relay was not heard for RelayHeard at the last look
	up    time.Time // when it was heard again after that (zero: heard from the start)
}

// NewPulse is a Pulse that tells told; it runs from Start.
func NewPulse(told func(Stall)) *Pulse { return &Pulse{told: told} }

// Relay sets how p learns when the share's relay was last heard (before
// Start). Without it every stall is NetworkStalled.
func (p *Pulse) Relay(heard func() time.Time) { p.heard = heard }

// Heard is when the share's relay was last heard (Relay); zero: no relay
// to hear.
func (p *Pulse) Heard() time.Time {
	if p == nil || p.heard == nil {
		return time.Time{}
	}
	return p.heard()
}

// Start runs p from now: the transfer waits for the network from here on.
func (p *Pulse) Start() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.on = true
	p.last.Store(time.Now().UnixNano())
	if p.t == nil {
		p.t = time.AfterFunc(StallAfter, p.check)
		return
	}
	p.t.Reset(StallAfter)
}

// Stop ends p's telling: what the transfer does from here needs no
// network (work on what it holds; every byte is in), or it ended. State
// keeps what was last told; Start runs p again.
func (p *Pulse) Stop() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.on = false
	if p.t != nil {
		p.t.Stop()
	}
}

// State is what p told last: a stall, when nothing has made progress
// since.
func (p *Pulse) State() Stall {
	if p == nil {
		return Moving
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

// check judges the transfer once StallAfter passed since the last
// progress, and again every pulseTick while it stands still; else it
// waits for that moment.
func (p *Pulse) check() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.on {
		return
	}
	now := time.Now()
	seen := p.last.Load()
	last := time.Unix(0, seen)
	if d := last.Add(StallAfter).Sub(now); d > 0 {
		p.t.Reset(d)
		return
	}
	// Progress noted from here on takes mu (slow) and tells Moving; one
	// noted just before shows in last: no stall is told then.
	p.slow.Store(true)
	if p.last.Load() != seen {
		p.t.Reset(StallAfter)
		return
	}
	next := now.Add(pulseTick)
	if s, lapse := p.judge(now, last); s != p.state {
		p.state = s
		p.told(s)
	} else if lapse.After(now) && lapse.Before(next) {
		next = lapse
	}
	p.t.Reset(next.Sub(now))
}

// judge is whose stall it is at now, last being the last progress, at
// least StallAfter ago; lapse, when not zero, is when the relay's last
// word turns RelayHeard old (the moment to look again).
func (p *Pulse) judge(now, last time.Time) (s Stall, lapse time.Time) {
	if p.heard == nil {
		return NetworkStalled, lapse
	}
	r := p.heard()
	if now.Sub(r) >= RelayHeard {
		p.down = true
		return NetworkStalled, lapse
	}
	lapse = r.Add(RelayHeard)
	if p.down { // heard again: the sessions get StallAfter from here to move
		p.down, p.up = false, r
	}
	// The other device's stall: the relay was heard after the transfer
	// last moved (a word from before it says nothing of the network
	// since), and StallAfter passed since the relay came back.
	if r.After(last) && now.Sub(p.up) >= StallAfter {
		return PeerStalled, lapse
	}
	return p.state, lapse // not known yet: what stands, stands
}

// Note is progress on a session of the transfer.
func (p *Pulse) Note() {
	if p == nil {
		return
	}
	p.last.Store(time.Now().UnixNano())
	if !p.slow.Load() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mute {
		return
	}
	p.slow.Store(false)
	if p.state == Moving {
		return
	}
	p.state = Moving
	if p.on {
		p.told(Moving)
		p.t.Reset(StallAfter)
	}
}

// Work says that a device of the transfer is at work on what it holds
// (the receiver's check of a resumed stage, its verify and commit: this
// device's own, or the other's as its authenticated word tells it).
// Nothing is to move on any session meanwhile, however long the work
// takes, so the end bounds of the transfer's sessions (WatchPulse) count
// from now as from a session's own progress: a session ends EndBound
// after the last Work when nothing moved since. For the stall it is no
// progress (Note is).
func (p *Pulse) Work() {
	if p == nil {
		return
	}
	p.work.Store(time.Now().UnixNano())
}

// worked is when Work last came (zero: never).
func (p *Pulse) worked() time.Time {
	if p == nil {
		return time.Time{}
	}
	if at := p.work.Load(); at != 0 {
		return time.Unix(0, at)
	}
	return time.Time{}
}

// WatchPulse is Watch(c) whose progress is also noted into p (nil: none),
// and whose bounds p.Work restarts.
func WatchPulse(c net.Conn, p *Pulse) net.Conn {
	w := &watched{Conn: c, last: time.Now(), pulse: p}
	w.t = time.AfterFunc(EndBound, w.check)
	return w
}

// NotePulse is c whose progress (a read that returned bytes, a write that
// handed bytes on and did not fail) is noted into p, with no end bound of
// its own.
func NotePulse(c net.Conn, p *Pulse) net.Conn { return &noted{Conn: c, pulse: p} }

type noted struct {
	net.Conn
	pulse *Pulse
}

func (c *noted) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.pulse.Note()
	}
	return n, err
}

func (c *noted) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if handed(n, err) > 0 {
		c.pulse.Note()
	}
	return n, err
}

// CloseWrite is c's half close where c has one, else nothing.
func (c *noted) CloseWrite() error {
	if hc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return nil
}
