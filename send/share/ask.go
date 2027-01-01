// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"context"
	"slices"
	"sync/atomic"
	"time"
)

// A relayed transfer has much on its way: up to 4 MiB on each of its
// sessions, 32 MiB over the 8 TCP connections of a receive where UDP is
// blocked. When the sender stops, those bytes still arrive, for a minute on
// a slow line, and the stall's rule (StallAfter with no byte) starts only
// behind them. So the receiver asks (Ask): it opens a session of the
// transfer that asks for nothing. Its connection is its own, so the answer
// waits behind no byte of a file, and a sender answers it before it reads
// what the session is for, one of an older release too.
const (
	// askEvery is how long after an answered ask went out the next one does.
	askEvery = 5 * time.Second
	// askAgain is how long an ask waits for its answer before another goes
	// out beside it.
	askAgain = 7 * time.Second
	// askQuiet is how long the first of the unanswered asks waits, at
	// least, before the other device counts as silent: with askEvery before
	// it, the stop is told within 24 s.
	askQuiet = 17 * time.Second
	// askKnown is how many asks were answered before a silence tells
	// something: the first one goes out while the queues of the lines still
	// fill, and its answer is no measure of the next.
	askKnown = 2
	// askSlow and askTrips: the first sign is up to 4 round trips away, each
	// behind whatever fills the queues of the two lines. The wait is askSlow
	// times what the slowest of the last askLast answers took (one behind a
	// full queue takes twice another's time), and askTrips times what the
	// newest waiting ask's connection to the relay took, one or two round
	// trips of this side's line as it is now.
	askSlow  = 2
	askLast  = 3
	askTrips = 5
	// askMoved is how long after the first unanswered ask went out a byte
	// must still have come: this device's network worked while nobody
	// answered. Else the bytes stopped too, and the stall's rule says so
	// as soon.
	askMoved = 3 * time.Second
	// askBound ends an ask nobody answers; askFast is how soon an ask that
	// failed was refused (by the relay, or on this device), which says
	// nothing of the other device.
	askBound = 30 * time.Second
	askFast  = 3 * time.Second
	// asksOut is how many asks may wait at once.
	asksOut = 3
)

// Ask asks the other device, until ctx ends, whether it is still there: ask
// opens a session to it, on a connection of its own, calls reached once the
// relay took that connection and alive at the first sign of the other device
// itself on the session, and returns nil once it is open. One goes out each
// askEvery, or once a slower one is answered, while p runs and when says that
// asks tell something (the transfer is relayed).
//
// A device that answered askKnown asks and now answers nothing for the wait
// (askQuiet, askSlow, askTrips; at most askBound), while bytes still come:
// PeerStalled is told, and stands while they go on coming, since they were
// sent before the other device stopped; its next answer tells Moving. An
// answer is progress as a byte is (Note): a receive whose last sessions open
// again gets no byte for longer than StallAfter where an open takes that
// long, from a device that answers all the while. Where fewer were
// answered, asks are refused or do not reach the relay, p is stopped or
// when says no, the bytes alone tell, as without Ask; a stall told by then
// stands through a refusal (the relay that forgot a silent device refuses
// for it). Asks end no session and no transfer: they change only what is
// told.
func (p *Pulse) Ask(ctx context.Context, when func() bool, ask func(ctx context.Context, reached, alive func()) error) {
	if p == nil {
		return
	}
	type out struct {
		at    time.Time
		trip  atomic.Int64 // how long it took to the relay; 0: not there yet
		reply atomic.Int64 // how long until the other device's first sign; 0: none yet
		err   error
		ended time.Time
	}
	results := make(chan *out, asksOut)
	ctx, cancel := context.WithCancel(ctx)
	n := 0
	defer func() {
		cancel()
		for ; n > 0; n-- {
			<-results
		}
	}()
	var answers [askLast]time.Duration // what the last ones took
	known := 0                         // how many there were
	var waits []*out                   // the unanswered asks, the oldest first
	from := time.Now()                 // asks that went out before it are over
	next, last := from.Add(askEvery), from
	t := time.NewTimer(askEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-results:
			n--
			if r.err != nil && r.reply.Load() == 0 && !r.at.Before(from) && (r.ended.Sub(r.at) < askFast || r.trip.Load() == 0) {
				waits = slices.DeleteFunc(waits, func(o *out) bool { return o == r }) // refused, or not even at the relay: nobody can tell
				next = r.ended.Add(askEvery)
			}
		case <-t.C:
		}
		now := time.Now()
		if !p.running() || !when() {
			from, waits, next, known, answers = now, nil, now.Add(askEvery), 0, [askLast]time.Duration{}
			p.unasked()
		}
		for i := len(waits) - 1; i >= 0; i-- { // the newest answered one: the ones after it still wait
			if d := waits[i].reply.Load(); d > 0 {
				answers[known%askLast], waits = time.Duration(d), waits[i+1:]
				known++
				if len(waits) == 0 {
					next = last.Add(askEvery)
				}
				p.answered()
				break
			}
		}
		for len(waits) > 0 && now.Sub(waits[0].at) >= askBound { // given up: a line this slow tells nothing by its asks
			waits = waits[1:]
		}
		if len(waits) > 0 && known >= askKnown {
			first := waits[0]
			var trip time.Duration // the newest one's that is there: the line's queue may have filled since the first
			for _, o := range waits {
				if d := time.Duration(o.trip.Load()); d > 0 {
					trip = d
				} else { // not there yet
					trip = max(trip, now.Sub(o.at))
				}
			}
			if now.Sub(first.at) >= max(askQuiet, askSlow*slices.Max(answers[:]), askTrips*trip) {
				p.silent(first.at.Add(askMoved))
			}
		}
		if !now.Before(next) {
			if n < asksOut {
				n++
				last = now
				o := &out{at: now}
				waits = append(waits, o)
				go func() {
					c, done := context.WithTimeout(ctx, askBound)
					defer done()
					first := func(d *atomic.Int64) bool { return d.CompareAndSwap(0, int64(max(time.Since(o.at), 1))) }
					alive := func() {
						if first(&o.reply) {
							p.Note() // now, not at the next look: the bytes' bound may end before it
						}
					}
					if o.err = ask(c, func() { first(&o.trip) }, alive); o.err == nil {
						alive()
					}
					o.ended = time.Now()
					results <- o
				}()
			}
			next = last.Add(askAgain)
			if !next.After(now) {
				next = now.Add(askAgain)
			}
		}
		t.Reset(min(next.Sub(now), pulseTick)) // no later: a wait may end, p stop, the path change
	}
}

// running: p was started and not stopped.
func (p *Pulse) running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.on
}

// silent: nobody answers the asks. It is the other device's stall when
// bytes came at or after moved; they are no progress from here on (mute).
func (p *Pulse) silent(moved time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.on || p.mute || p.last.Load() < moved.UnixNano() {
		return
	}
	p.mute = true
	p.slow.Store(true)
	if p.state != PeerStalled {
		p.state = PeerStalled
		p.told(PeerStalled)
	}
}

// answered: the other device answered an ask. A stall that silent told ends
// when bytes came since StallAfter; else it stands until the next.
func (p *Pulse) answered() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.mute {
		return
	}
	p.mute = false
	if p.on && p.state != Moving && time.Since(time.Unix(0, p.last.Load())) < StallAfter {
		p.state = Moving
		p.told(Moving)
	}
}

// unasked: no ask tells anything now: bytes are progress again.
func (p *Pulse) unasked() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mute = false
}
