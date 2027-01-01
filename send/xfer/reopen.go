// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"cmp"
	"context"
	"errors"
	"time"
)

// reopens is a receive's patience with sessions that fail to open or are
// cut (spec Reopen.tla), from its first session's opening to its last's
// end: when the next open may run, and when there is none.
type reopens struct {
	// budget is the failed sessions in a row, no chunk written between
	// them, that end the receive (spec Budget).
	budget   int
	outage   time.Duration // Receiving.Outage
	failures int
	counted  int                                  // the failures counted in all: a session opened before the last one adds none
	tries    int                                  // the failures in a row, opens too: the wait's exponent
	next     time.Time                            // no open before it
	down     bool                                 // the last open failed (Outage): one at a time
	since    time.Time                            // while no session is open: when the last one ended
	paused   func() (now bool, all time.Duration) // Receiving.Paused
	before   time.Duration                        // the pauses until since
	lastErr  error
	openErr  error // the last outage's
}

func newReopens(o Receiving) *reopens {
	p := &reopens{outage: o.Outage, paused: o.Paused}
	if p.paused == nil {
		p.paused = func() (bool, time.Duration) { return false, 0 }
	}
	p.sessions(o.K)
	p.alone()
	return p
}

// alone: from now on no session is open.
func (p *reopens) alone() {
	p.since = time.Now()
	_, p.before = p.paused()
}

// sessions sets the budget for a receive of k sessions at once. It is the
// caller's K, not the sessions a small transfer has: a transfer of one
// piece has one session at once, and its first cut one would end it.
func (p *reopens) sessions(k int) {
	p.budget = max(1, k)
	if p.outage > 0 { // the cut that starts an outage is not the whole of it (K 1)
		p.budget = max(2, p.budget)
	}
}

// failed starts the wait before the next open, unless one runs (those cut
// together start one: spec Failed).
func (p *reopens) failed() {
	if now := time.Now(); !now.Before(p.next) {
		p.tries++
		p.next = now.Add(reopenWait(p.tries))
	}
}

// cut is a session that opened and failed: one of the budget, unless it
// was opened (born: counted then) before the last that counted (spec
// Notice), or a pause cut it.
func (p *reopens) cut(born int) {
	p.failed()
	if now, _ := p.paused(); born == p.counted && !now {
		p.counted++
		p.failures++
	}
}

// missed is an open that got no answer: with an Outage no failure of the
// budget, else one.
func (p *reopens) missed(err error) {
	p.failed()
	if p.outage > 0 { // no failure of the budget
		p.down, p.openErr = true, err
	} else {
		p.failures++
	}
}

// keep keeps err as what ended the receive, should it end: the first, or
// the last that was an answer.
func (p *reopens) keep(err error) {
	if p.lastErr == nil || answers(err) {
		p.lastErr = err
	}
}

// answers says that err is the peer's or the relay's answer, no outage:
// another open would get it again.
func answers(err error) bool { return errors.Is(err, ErrRefused) || errors.Is(err, ErrProtocol) }

// pausedLook is how often a paused receive looks whether an outage follows.
const pausedLook = time.Second

// left is what is left of Outage while no session is open. No pause is part
// of it.
func (p *reopens) left() time.Duration {
	now, all := p.paused()
	left := p.outage - (time.Since(p.since) - (all - p.before))
	if now {
		left = max(left, pausedLook)
	}
	return left
}

// expire runs giveUp once nothing is left of Outage. stop ends it, and says
// whether giveUp ran.
func (p *reopens) expire(giveUp func()) (stop func() bool) {
	if p.outage == 0 {
		return func() bool { return false }
	}
	opened, over := make(chan struct{}), make(chan bool, 1)
	go func() {
		for left := p.left(); left > 0; left = p.left() {
			select {
			case <-opened:
				over <- false
				return
			case <-time.After(left):
			}
		}
		giveUp()
		over <- true
	}()
	return func() bool { close(opened); return <-over }
}

// over is the end of a receive no session could be opened for (spec
// GiveUp, Overdue).
func (p *reopens) over() error {
	return &OutageError{For: p.outage, Err: cmp.Or(p.openErr, p.lastErr, context.DeadlineExceeded)}
}

// firstSession opens the receive's first session (Receiving.Open) and reads
// the offer from it, tried again as stripe tries the later ones: an open
// that failed for Outage at most, a session cut before its offer came
// whole up to the budget, paced (spec Reopen.tla Open, Fail, Notice: Init
// has no session open). An answer ends it at once. giveUp cancels ctx, the
// opens' context: an open that never returns is over with Outage. It sets
// o.K and o.Spread as Receiving.Opened says.
func firstSession(ctx context.Context, giveUp func(), p *reopens, o *Receiving) (s Session, c *conn, frames [][]byte, sum string, err error) {
	fail := func(err error) (Session, *conn, [][]byte, string, error) { return nil, nil, nil, "", err }
	for {
		if p.failures >= p.budget {
			return fail(p.lastErr)
		}
		wait := time.Until(p.next)
		if o.Outage > 0 {
			left := p.left()
			if left <= 0 {
				return fail(p.over())
			}
			wait = min(wait, left)
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return fail(ctx.Err())
			case <-time.After(wait):
			}
			continue
		}
		stopped := p.expire(giveUp)
		s, err = o.Open(ctx)
		overdue := stopped()
		switch {
		case overdue || ctx.Err() != nil:
			if err == nil {
				_ = s.Reset()
			}
			if overdue {
				return fail(p.over())
			}
			return fail(ctx.Err())
		case err != nil && answers(err):
			return fail(err)
		case err != nil:
			p.missed(err)
			p.keep(err)
			continue
		}
		p.down = false
		if o.Opened != nil {
			o.K, o.Spread = o.Opened(s)
			p.sessions(o.K)
		}
		stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
		c = newConn(s)
		frames, sum, err = manifest(c, or(o.MaxManifest, maxManifest))
		stop()
		switch {
		case err == nil:
			return s, c, frames, sum, nil
		case answers(err): // the sender's words, or none of its protocol's
			_ = s.Close()
			return fail(err)
		}
		_ = s.Reset()
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		p.alone()
		p.cut(p.counted)
		p.keep(err)
	}
}
