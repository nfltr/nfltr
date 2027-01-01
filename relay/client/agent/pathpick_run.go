// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net/netip"
	"sync/atomic"
	"time"
)

// meter is one direction of a session for the path choice (pathpick.go): the
// bytes its application took, which its acknowledgements cover, and the
// time it waited in Read for them (a reader that never waits is the
// bottleneck itself); or those it wrote, and its wait for the window's room,
// which the peer's acknowledgements make.
type meter struct {
	n, waited atomic.Int64
}

func (m *meter) add(n int, since time.Time) {
	m.waited.Add(int64(time.Since(since)))
	m.n.Add(int64(n))
}

// meters are a session's two directions.
type meters struct{ in, out meter }

// Read is the session's Read, measured when the client chooses paths.
func (c *psConn) Read(p []byte) (int, error) {
	t := time.Now()
	n, err := c.Conn.Read(p)
	c.in.Add(int64(n))
	if c.meter != nil {
		c.meter.in.add(n, t)
	}
	return n, err
}

// Write is the session's Write, measured as Read is.
func (c *psConn) Write(p []byte) (int, error) {
	t := time.Now()
	n, err := c.Conn.Write(p)
	if c.meter != nil {
		c.meter.out.add(n, t)
	}
	return n, err
}

// pickState is a pair's path choice: every session of the pair (one
// share's address) carries on the path it picks. faster and changed are
// read and set anywhere; the rest is pickLoop's alone.
type pickState struct {
	faster  atomic.Bool // on the relay route by the choice: tryDirect waits
	changed atomic.Bool // a network or candidate change since the last choice
	// relayKnown: a relay window was measured; hold: until when (UnixNano)
	// a first move to a direct path that is not a LAN's waits for one
	relayKnown atomic.Bool
	hold       atomic.Int64

	path          string // the path every session carries on ("" mixed, none yet)
	since, at     time.Time
	direct, relay []goodput
	acc           pickAcc // the window being taken
	switches      int
	retries       int
	retrying      bool
	pinned        bool
	last          map[*DirectSession]meterRead
}

// pickAcc is a window being taken, tick by tick: the bytes read, the
// time the reading sessions waited, and the time they had (busy).
type pickAcc struct {
	bytes, waited int64
	busy, dur     time.Duration
}

// meterRead is one session's meters at a tick, and the stream it was on.
type meterRead struct {
	in, out carried
	epoch   uint64
}

type carried struct{ n, waited int64 }

func (m *meter) read() carried { return carried{m.n.Load(), m.waited.Load()} }

// since is what the session's busier direction moved since was.
func (r meterRead) since(was meterRead) carried {
	in := carried{r.in.n - was.in.n, r.in.waited - was.in.waited}
	if out := (carried{r.out.n - was.out.n, r.out.waited - was.out.waited}); out.n > in.n {
		return out
	}
	return in
}

// pickTick is how often a pair's sessions are read: a window ends at
// pickWindow, or at a path change if it is half that long (a share's
// relayed start before its direct path forms is often under a window).
const pickTick = 250 * time.Millisecond

// pickLoop reads each pair's sessions every pickTick until there is none, or
// Close; done closes with it.
func (d *DirectClient) pickLoop(done chan struct{}) {
	defer close(done)
	t := time.NewTicker(pickTick)
	defer t.Stop()
	for {
		select {
		case <-d.punching.Done():
			return
		case <-t.C:
			if d.pickRound(); d.pickDone() {
				return
			}
		}
	}
}

// pickDone: no session is left to read, and the next one starts a loop.
func (d *DirectClient) pickDone() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.sessions) > 0 {
		return false
	}
	d.picking = nil
	return true
}

// pickRound takes one tick of each pair with sessions.
func (d *DirectClient) pickRound() {
	now := time.Now()
	by := map[*directPair][]*DirectSession{}
	d.mu.Lock()
	ss := make([]*DirectSession, 0, len(d.sessions))
	for s := range d.sessions {
		ss = append(ss, s)
	}
	d.mu.Unlock()
	for _, s := range ss {
		s.mu.Lock()
		p := s.pair
		s.mu.Unlock()
		if p != nil && !s.ended() && s.nc.meter != nil {
			by[p] = append(by[p], s)
		}
	}
	for p, ss := range by {
		d.pickPair(p, ss, now)
	}
}

// pickPair adds the tick since the last one to p's window. A tick in
// which a session moved, or whose sessions' paths differ, is dropped and
// ends the window (kept when half a window long); a new stint on a path
// starts once they agree. A full window goes to its path's windows and
// p's path is chosen.
func (d *DirectClient) pickPair(p *directPair, ss []*DirectSession, now time.Time) {
	st := &p.pk
	path, moved := "", false
	var bytes, waited int64
	active := 0
	cur := make(map[*DirectSession]meterRead, len(ss))
	for i, s := range ss {
		r := meterRead{in: s.nc.meter.in.read(), out: s.nc.meter.out.read(), epoch: s.c.Epoch()}
		cur[s] = r
		was, ok := st.last[s]
		if ok && was.epoch != r.epoch {
			moved = true
		}
		sp := s.c.Path()
		if sp == PathPunched { // off the relay route either way: one choice
			sp = PathDirect
		}
		if i == 0 {
			path = sp
		} else if sp != path {
			path = ""
		}
		if m := r.since(was); m.n > 0 {
			bytes += m.n
			waited += m.waited
			active++
		}
	}
	st.last = cur
	if path != st.path {
	}
	tick := now.Sub(st.at)
	st.at = now
	if path != st.path || path == "" || moved || tick <= 0 || tick > pickWindow { // the last: the pair had no session meanwhile
		if st.acc.dur >= pickWindow/2 {
			d.pickWindowEnd(p, ss, now, false) // the path changed under it: measured, not chosen on
		}
		st.acc = pickAcc{}
		if path != st.path || path == "" {
			st.path, st.since = path, now
			switch path { // a new stint on path: its windows from now
			case PathDirect:
				st.direct = nil
			case PathRelayed:
				st.relay = nil
			}
		}
		return
	}
	st.acc.bytes += bytes
	st.acc.waited += waited
	st.acc.busy += tick * time.Duration(active)
	st.acc.dur += tick
	if st.acc.dur >= pickWindow {
		d.pickWindowEnd(p, ss, now, true)
		st.acc = pickAcc{}
	}
}

// pickWindowEnd adds the window taken (st.acc, on st.path) to its path's
// windows and, with choose, acts on p's choice: limited when it carried less than
// pickMinBytes a window (the sender had little to send) or its readers
// waited for bytes under pickBusy of their time (the receiver was the
// bottleneck).
func (d *DirectClient) pickWindowEnd(p *directPair, ss []*DirectSession, now time.Time, choose bool) {
	st := &p.pk
	a, path := st.acc, st.path
	w := goodput{bytes: a.bytes, dur: a.dur,
		limited: float64(a.bytes) < pickMinBytes*a.dur.Seconds()/pickWindow.Seconds() || float64(a.waited) < pickBusy*float64(a.busy)}
	if path == PathDirect {
		st.direct = append(st.direct, w)[max(0, len(st.direct)+1-pickKeep):]
	} else {
		st.relay = append(st.relay, w)[max(0, len(st.relay)+1-pickKeep):]
		if !w.limited {
			st.relayKnown.Store(true)
		}
	}
	if st.pinned && st.changed.Swap(false) { // measured on a network that is no more
		st.pinned, st.switches, st.retries = false, 0, 0
	}
	if st.pinned || !choose {
		return
	}
	faster := st.faster.Load()
	out := pick(pickIn{now: now, path: path, since: st.since, lan: d.lan(p), direct: st.direct, relay: st.relay,
		remaining: d.remaining(), switches: st.switches, retries: st.retries, faster: faster, retrying: st.retrying,
		changed: path == PathRelayed && faster && st.changed.Swap(false)})
	if out.evaluated && d.cfg.picked != nil {
		v := "stay"
		if out.v == pickSwitch {
			v = "relay"
		}
		d.cfg.picked(v)
	}
	switch out.v {
	case pickStay:
		if out.evaluated {
			st.retrying = false // kept: direct is at least as fast
		}
		return
	case pickPin:
		st.pinned = true
		st.changed.Store(false)
		if out.to == path {
			return
		}
	case pickSwitch:
		st.switches++
	}
	if path == PathDirect { // to the relay route
		st.retrying = false
		st.changed.Store(false)
		st.faster.Store(true)
		for _, s := range ss {
			go s.toRelay()
		}
		return
	}
	st.retries++ // a retry of direct
	st.retrying = true
	st.faster.Store(false)
	for _, s := range ss {
		select {
		case s.moved <- struct{}{}:
		default:
		}
	}
}

// remaining is what the client's transfer has left, < 0: not known.
func (d *DirectClient) remaining() int64 {
	if d.cfg.Remaining == nil {
		return -1
	}
	return d.cfg.Remaining()
}

// lan: p's direct path is a LAN's (lanPeer).
func (d *DirectClient) lan(p *directPair) bool {
	lp := p.live.Load()
	return lp != nil && d.lanPeer(lp.peer)
}

// lanPeer: a direct path to peer is a LAN's: peer on a LAN of this machine
// (lanOf), at a loopback address, or at this client's own public address
// (both behind one NAT).
func (d *DirectClient) lanPeer(peer netip.AddrPort) bool {
	a := peer.Addr().Unmap()
	if d.ep.lan != nil {
		return d.ep.lan(peer)
	}
	if a.IsLoopback() || d.ep.lanOf()(peer) {
		return true
	}
	own := d.known.Load()
	return own != nil && own.Addr().Unmap() == a
}

// pickStart starts the path choice with a client's session, and p's hold at
// its first one (a transfer's relayed start).
func (d *DirectClient) pickStart(p *directPair) {
	d.mu.Lock()
	if d.picking == nil {
		d.picking = make(chan struct{})
		go d.pickLoop(d.picking)
	}
	d.mu.Unlock()
	if d.cfg.Remaining != nil {
		p.pk.hold.CompareAndSwap(0, time.Now().Add(pickWindow+pickTick).UnixNano())
	}
}

// pickHold waits, before a session's move to a direct path to peer that
// is not a LAN's, until the relay's goodput was measured on the payload
// (one window), at most until p's hold passes: the comparison after the
// dwell needs it, and a share that goes direct within a second of its
// start would otherwise have none. p.mu held (a channel's: the wait is
// the bubble's clock).
func (s *DirectSession) pickHold(p *directPair, peer netip.AddrPort) {
	if s.d.cfg.Remaining == nil || s.d.lanPeer(peer) {
		return
	}
	for !p.pk.relayKnown.Load() {
		wait := time.Until(time.Unix(0, p.pk.hold.Load()))
		if wait <= 0 {
			return
		}
		select {
		case <-s.c.Done():
			return
		case <-time.After(min(wait, pickTick)):
		}
	}
}

// toRelay moves the session from its direct path onto the relay route,
// the path choice's (ReasonRelayFaster); one move at a time with
// fallback's. A failed open leaves it direct: the next window chooses
// again.
func (s *DirectSession) toRelay() {
	select {
	case s.falling <- struct{}{}:
	case <-s.c.Done():
		return
	}
	defer func() { <-s.falling }()
	s.mu.Lock()
	key, pair := s.key, s.pair
	s.mu.Unlock()
	if s.c.Path() == PathRelayed || key == nil || s.anon {
		return
	}
	_ = s.moveRelayed(pair, key, ReasonRelayFaster)
}
