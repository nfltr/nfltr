// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/nfltr/nfltr/send/xfer"
)

// Whoever holds a link can send as slowly as a session may and come back at
// each end, and an inbox knows nothing of a link's holder that would tell it
// from the next. So nobody has a place for good while others wait.
const RecvTurn = 5 * time.Minute // how long a transfer keeps its place whoever waits

var RecvLine = 10 * time.Minute // the most that one waits for a place (a test's shorter)

// Turns are places for so many at once. While all are taken, the next in line
// gets the place of the slowest that has had its own for RecvTurn.
type Turns struct {
	mu   sync.Mutex
	in   []*Turn
	line []*Turn
	news chan struct{} // closed at the next change
}

// Turn is one that has a place, or waits for one.
type Turn struct {
	cut  func()       // ends it: what arrived stays, and its sender may come back
	runs func() *Turn // nil, or whose time counts in place of its own (a session's: its transfer's; nil: it has none)

	mu    sync.Mutex
	began time.Time     // zero: it has not got all it needs, and is not slow
	since time.Time     // zero, or since when it works on what it holds
	own   time.Duration // that work before
	bytes int64
	over  bool // it was cut
}

// errTurn ends a transfer whose place another got.
var errTurn = errors.New("others waited for its place; it goes on when its sender comes back")

func (t *Turn) begin() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.began = time.Now()
}

func (t *Turn) got(n int) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bytes += int64(n)
}

// busy is told when it works on what it holds (xfer.Receiving.Busy): its sender
// can do nothing about that time.
func (t *Turn) busy(on bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if on {
		t.since = time.Now()
	} else if !t.since.IsZero() {
		t.own += time.Since(t.since)
		t.since = time.Time{}
	}
}

// had is how long t has had its place, of which bytes came; !ok: it is not
// ended now.
func (t *Turn) had() (d time.Duration, bytes int64, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.began.IsZero() || !t.since.IsZero() || t.over {
		return 0, 0, false
	}
	return time.Since(t.began) - t.own, t.bytes, true
}

// slowest is the slowest of ts that has had its place for RecvTurn, or in how
// long to look again.
func slowest(ts []*Turn) (s *Turn, look time.Duration) {
	look = RecvTurn
	var least float64
	for _, t := range ts {
		d, n, ok := t.had()
		if ok && t.runs != nil {
			if of := t.runs(); of == nil {
				ok = false
			} else if have, _, runs := of.had(); !runs {
				ok = false
			} else {
				d = min(d, have)
			}
		}
		if !ok {
			continue
		}
		if d < RecvTurn {
			look = min(look, RecvTurn-d)
		} else if rate := float64(n) / d.Seconds(); s == nil || rate < least {
			s, least = t, rate
		}
	}
	return s, look
}

func (t *Turn) end() {
	t.mu.Lock()
	t.over = true
	t.mu.Unlock()
	t.cut()
}

// changed wakes who waits. p.mu held.
func (p *Turns) changed() {
	if p.news != nil {
		close(p.news)
		p.news = nil
	}
}

func (p *Turns) leave(t *Turn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.in = slices.DeleteFunc(p.in, func(x *Turn) bool { return x == t })
	p.changed()
}

// Now gives t one of n places at once, that of the slowest if need be, or none.
func (p *Turns) Now(n int, t *Turn) (leave func(), ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.in) >= n {
		s, _ := slowest(p.in)
		if s == nil {
			return nil, false
		}
		s.end()
		p.in = slices.DeleteFunc(p.in, func(x *Turn) bool { return x == s })
	}
	p.in = append(p.in, t)
	return func() { p.leave(t) }, true
}

// Wait gives t one of n places, those who came first before it. busy: there was
// none for RecvLine. Its other error is ctx's.
func (p *Turns) Wait(ctx context.Context, n int, t *Turn, busy *xfer.Refusal) (leave func(), err error) {
	late := time.NewTimer(RecvLine)
	defer late.Stop()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.line = append(p.line, t)
	defer func() {
		p.line = slices.DeleteFunc(p.line, func(x *Turn) bool { return x == t })
		p.changed()
	}()
	for {
		look := RecvTurn
		if p.line[0] == t {
			if len(p.in) < n {
				p.in = append(p.in, t)
				return func() { p.leave(t) }, nil
			}
			if !slices.ContainsFunc(p.in, (*Turn).ended) { // else that one's place comes
				var s *Turn
				if s, look = slowest(p.in); s != nil {
					s.end()
				}
			}
		}
		if p.news == nil {
			p.news = make(chan struct{})
		}
		news, again := p.news, time.NewTimer(look)
		p.mu.Unlock()
		select {
		case <-news:
		case <-again.C:
		case <-late.C:
			err = busy
		case <-ctx.Done():
			err = context.Cause(ctx)
		}
		again.Stop()
		p.mu.Lock()
		if err != nil {
			return nil, err
		}
	}
}

func (t *Turn) ended() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.over
}
