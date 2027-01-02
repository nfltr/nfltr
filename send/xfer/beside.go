// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import "time"

// A connection keeps the route it drew for its life, and some routes lose
// so much that it crawls while a new one beside it would run. So a receive
// that stays slow (slowRate over slowFor, all its sessions together) opens
// one more session (Receiving.Beside), gives it what no session has or else
// the later half of what the session with the most left has not read, and
// both go on (spec Stripe.tla Split). After besideFor the sessions that
// brought less than a clearly-th of what the new one did are closed, and
// their rest goes to new ones (Close). When none did, the line is slow, not
// the route: the new one stays as one more, the next try waits twice as
// long, and besideMost of those in a row are the last. Every session that
// ends meanwhile is replaced (more): a sender that moves its sessions to a
// better leg waits for the one in the first one's place. No chunk is written
// twice; what a closed session had on its way is sent again, its window at
// most.
const (
	slowRate    = 512 << 10 // bytes a second
	slowFor     = 10 * time.Second
	besideFor   = 5 * time.Second
	clearly     = 3
	besidePause = 30 * time.Second
	besideMost  = 4
	besideLook  = time.Second     // how often a receive looks
	besideQuiet = 3 * time.Second // nothing came for so long: a cut, maybe
)

// besides is a receive's tries.
type besides struct {
	since   time.Time       // the slow stretch's start, and the bytes that had come by then
	base    int64           //
	last    int64           // what had come at the last look that saw more, and when
	heard   time.Time       //
	next    time.Time       // no try before it
	lost    int             // the tries in a row that found nothing faster
	opening bool            // a try's session is being opened
	fresh   *sess           // the try's session; nil: none
	judge   time.Time       // when it is compared
	from    map[*sess]int64 // the bytes each other session had brought when it began
}

// again starts the stretch at now: enough came, or nothing was to come.
func (b *besides) again(now time.Time, came int64) { b.since, b.base = now, came }

// slow reports whether too little came for slowFor, came bytes in all by
// now. A receive that gets nothing at all is cut off or its sender stopped:
// another route helps neither, and what follows is a new stretch.
func (b *besides) slow(now time.Time, came int64) bool {
	quiet := now.Sub(b.heard)
	if came != b.last {
		b.last, b.heard = came, now
	}
	if b.since.IsZero() || quiet >= slowFor || came-b.base >= int64(slowRate*slowFor/time.Second) {
		b.again(now, came)
	}
	return now.Sub(b.since) >= slowFor && quiet < besideQuiet
}

// try reports whether a session is to be opened beside the others now.
func (b *besides) try(now time.Time, came int64) bool {
	return b.slow(now, came) && !b.opening && b.fresh == nil && b.lost < besideMost && !now.Before(b.next)
}

// more is how many sessions the receive may have beyond its K: those of the
// tries that found nothing faster, and the one of the try under way.
func (b *besides) more() int {
	if b.opening || b.fresh != nil {
		return b.lost + 1
	}
	return b.lost
}

// failed ends a try that found nothing faster.
func (b *besides) failed(now time.Time, came int64) {
	b.opening, b.fresh, b.from = false, nil, nil
	b.next = now.Add(besidePause << b.lost)
	b.lost++
	b.again(now, came)
}

// began starts the comparison of fresh with the other sessions.
func (b *besides) began(now time.Time, fresh *sess, active map[*sess]bool) {
	b.opening, b.fresh, b.judge, b.from = false, fresh, now.Add(besideFor), map[*sess]int64{}
	for s := range active {
		if s != fresh {
			b.from[s] = s.heard.n.Load()
		}
	}
}

// slower ends the comparison: the sessions to close, those fresh is clearly
// faster than.
func (b *besides) slower(now time.Time, came int64, active map[*sess]bool) (out []*sess) {
	got := b.fresh.heard.n.Load()
	for s, n := range b.from {
		if active[s] && !s.closing && got >= maxData && got >= clearly*(s.heard.n.Load()-n) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		b.failed(now, came)
		return nil
	}
	b.fresh, b.from, b.lost, b.next = nil, nil, 0, time.Time{}
	b.again(now, came)
	return out
}

// takes takes the next chunk of s's set for its reader; false when the rest
// of what its sender sends is another session's (split).
func (r *receiver) takes(s *sess) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.given && s.taken == setLen(s.set) {
		return false
	}
	s.taken++
	return true
}

// split takes the later half of what no reader took of the set of the
// session of active with the most left, for to, a session beside it; nil:
// none has two chunks left.
func (r *receiver) split(active map[*sess]bool, to *sess) []piece {
	r.mu.Lock()
	defer r.mu.Unlock()
	var from *sess
	most := int64(1)
	for s := range active {
		if left := setLen(s.set) - s.taken; !s.closing && left > most {
			from, most = s, left
		}
	}
	if from == nil {
		return nil
	}
	own := setLen(from.set) - most/2
	set := rest(from.set, own)
	from.set, from.given = first(from.set, own), true
	if r.parted == nil {
		r.parted = map[int]bool{}
	}
	for _, p := range set {
		r.parted[p.i] = true
	}
	r.trSplit(from, to, set)
	return set
}

// first is set's first n chunks.
func first(set []piece, n int64) (out []piece) {
	for _, p := range set {
		if n <= 0 {
			break
		}
		p.r[1] = min(p.r[1], p.r[0]+n)
		n -= p.r[1] - p.r[0]
		out = append(out, p)
	}
	return out
}
