// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"errors"
	"time"
)

// A paused end (spec/SharePark.tla): a phone that
// is about to suspend the app says PARK and, once the app runs again, BACK.
// Between them the relay keeps the share for that end: neither its missing
// carrier (Abandon), nor a frame that waits for it, nor the quiet bound ends
// it, only the park's own bound and the share's deadline, which no park
// moves. A share that ends meanwhile keeps the paused end's token until the
// park's bound, so that the end reads why when it is back.
//
// Before the two ends paired there is no key to seal a word with: the PARK
// and BACK of an end that has not confirmed yet have no body and go to the
// relay alone (parkEarly). The code stays claimable, what the claimer sends
// waits for the sender, and the relay tells the claimer of the pause
// (NoticePeerPaused).

// ParkFor is how long one PARK keeps a share, at the relay and by the other
// end's own timer.
const ParkFor = 10 * time.Minute

const (
	// parkWords is how many words wait for a paused end; a PARK past it is
	// refused, a BACK never is.
	parkWords = 8
	// maxParkFrame is a PARK's or BACK's most bytes: its sealed word.
	maxParkFrame = 64
)

// ErrPauseOver: a paused end did not come back within ParkFor, so the share
// ended (notice 29).
var ErrPauseOver = errors.New("the share was paused for more than 10 minutes, so it stopped; share again")

// ErrParkFull: the relay does not hold a paused share for this end (notice
// 27): its share ends, as one of an end that cannot pause does.
var ErrParkFull = errors.New("the relay does not keep one more paused share for this network; share again")

// errNoPark is a Park of an end whose relay does not hold paused shares.
var errNoPark = errors.New("this share cannot be paused (its relay or the other side does not know how)")

// parking is a box's paused ends.
type parking struct {
	until   [2]time.Time    // end i is paused until then (zero: it is not)
	keep    [2]time.Time    // the share ended while end i was paused: its token answers until then
	on      [2]*carrierHold // the carrier end i said PARK on: nothing more is written on it, its reader is suspended
	refused [2]bool         // end i's PARK was refused: its share only ends from here
	n       [2]uint64       // end i's PARKs answered (parkTell)
	words   [2]uint64       // the sealed words read from end i (NoticeWords)
	counted bool            // the box counts as a paused share of its opener's source
	gen     [2]uint64       // end i's pauses begun and ended before the pairing (pauseTell)
	back    time.Time       // the last end of such a pause: Handshake starts again there
}

func parkFrame(k FrameKind) bool { return k == FramePark || k == FrameBack }

// parks: this relay holds the box for a paused end.
func (b *box) parks() bool { return b.kind == KindShare }

func (p *parking) kept() bool { return !p.keep[0].IsZero() || !p.keep[1].IsZero() }

func (p *parking) keptUntil() time.Time { return latest(p.keep[0], p.keep[1]) }

func (b *box) parked(i int) bool { return !b.pause.until[i].IsZero() }
func (b *box) anyParked() bool   { return b.parked(0) || b.parked(1) }

// parkOver: a paused end did not come back in time.
func (b *box) parkOver(now time.Time) bool {
	return b.parked(0) && now.After(b.pause.until[0]) || b.parked(1) && now.After(b.pause.until[1])
}

// early: f is a pause's frame of an end that has not confirmed: with no
// body, as no key exists yet. The claimer pauses only while it waits for a
// paused sender.
func (b *box) early(me int, f Frame) bool {
	if !parkFrame(f.Kind) || len(f.Body) != 0 || b.seen[me] >= 2 || !b.parks() {
		return false
	}
	return f.Kind == FrameBack || !b.parked(me)
}

// parkEarly takes end me's PARK or BACK before the pairing
// (spec/SharePark.tla Take, Open): the other end's queue does not get it. A
// refused PARK leaves the share as it was. r.mu held.
func (r *Rendezvous) parkEarly(b *box, me int, f Frame) {
	b.pause.words[me]++
	if f.Kind == FrameBack {
		b.pause.refused[me] = false
		if b.parked(me) {
			now := r.now()
			r.endPark(b, me)
			b.moved, b.idle[me], b.prog[me], b.pause.back = now, now, now, now
			b.pause.gen[me]++
			r.track(b, me)
		}
	} else {
		b.pause.n[me]++
		full := !b.anyParked() && r.heldBy[b.from].parked >= r.lim.parks()
		if b.pause.refused[me] = full || me == 1 && !b.parked(0); !b.pause.refused[me] {
			b.pause.gen[me]++
			r.startPark(b, me)
		}
	}
	r.fix(b)
	b.signal()
}

// startPark keeps b for end me, whose PARK was taken. r.mu held.
func (r *Rendezvous) startPark(b *box, me int) {
	if !b.pause.counted {
		h := r.heldBy[b.from]
		b.pause.counted = true
		h.parked++
		r.heldBy[b.from] = h
	}
	b.pause.until[me] = r.now().Add(ParkFor)
	b.pause.on[me] = r.byTok[b.tok[me]].cur
	r.track(b, me)
}

// parkRoom: b's source has room for one more paused share. A paired share
// takes the place of the source's oldest paused one that nobody claimed
// (spec/SharePark.tla Evicted). r.mu held.
func (r *Rendezvous) parkRoom(b *box) bool {
	if b.anyParked() || r.heldBy[b.from].parked < r.lim.parks() {
		return true
	}
	var old *box
	for _, o := range r.due { // at most Limits.Sessions and the quarantined
		if o.from == b.from && o.st == stOpen && o.parked(0) && (old == nil || o.pause.until[0].Before(old.pause.until[0])) {
			old = o
		}
	}
	if old == nil {
		return false
	}
	r.free(old, "parkfull", ErrParkFull)
	return true
}

// handshakeBy is when b's pairing is late: Handshake from the claim, or from
// the last pause's end; none (false) while an end is paused.
func (b *box) handshakeBy() (time.Time, bool) {
	if b.claimed.IsZero() || b.confirmed() || b.anyParked() {
		return time.Time{}, false
	}
	return latest(b.claimed, b.pause.back).Add(Handshake), true
}

// park takes end me's PARK or BACK, checked (spec/SharePark.tla Take). Both
// go to the other end's queue past its window: a BACK that waited for an end
// that is paused too would let the park it ends run out. r.mu held.
func (r *Rendezvous) park(b *box, me int, f Frame) {
	now := r.now()
	if f.Kind == FrameBack {
		if b.pause.refused[me] { // its PARK went to nobody: the words have a gap
			r.free(b, "pause", ErrParkFull)
			return
		}
		r.endPark(b, me)
		b.moved, b.idle[me], b.prog[me] = now, now, now
		r.track(b, me)
		r.queue(b, me, f)
		return
	}
	b.pause.n[me]++
	if len(b.q[1-me])+b.out[1-me] >= parkWords || !r.parkRoom(b) {
		b.pause.refused[me] = true
		b.pause.words[me]++ // read, though it goes nowhere
		b.signal()
		return
	}
	r.startPark(b, me)
	r.queue(b, me, f)
}

// endPark ends end i's park, giving the box's place among its source's
// paused shares back with the last one. r.mu held.
func (r *Rendezvous) endPark(b *box, i int) {
	b.pause.until[i], b.pause.keep[i], b.pause.on[i] = time.Time{}, time.Time{}, nil
	r.parkedLess(b)
}

func (r *Rendezvous) parkedLess(b *box) {
	if !b.pause.counted || b.anyParked() {
		return
	}
	b.pause.counted = false
	h := r.heldBy[b.from]
	h.parked--
	r.heldBy[b.from] = h
}

// keepParked: b, just ended, keeps its paused ends' tokens until their
// parks' bounds (spec/SharePark.tla EndBox); false: no end is paused, or its
// bound passed. Nobody claims it, and its address is served no more. r.mu
// held.
func (r *Rendezvous) keepParked(b *box) bool {
	now := r.now()
	for i := range 2 {
		if b.parked(i) && b.pause.until[i].After(now) {
			b.pause.keep[i] = b.pause.until[i]
		}
		b.pause.until[i] = time.Time{}
	}
	r.parkedLess(b)
	if !b.pause.kept() {
		return false
	}
	r.received(b) // it waits for nobody any more
	r.unbind(b)
	r.unlink(b)
	r.fix(b)
	b.signal()
	return true
}

// holds: nothing is written to this end now: the carrier that serves it is
// the one it said PARK on, whose reader is suspended, and what is written on
// it may never be read. The next carrier, or BACK, ends it. r.mu held.
func (e *RelayEnd) holds() bool {
	p := &e.b.pause
	return (!p.until[e.me].IsZero() || !p.keep[e.me].IsZero()) && p.on[e.me] != nil && p.on[e.me] == e.cur
}

// parkTell is the relay's answer to this end's PARK, once on each carrier
// while it holds. r.mu held.
func (e *RelayEnd) parkTell(t *peerTold) (Frame, bool) {
	p := &e.b.pause
	if t.park == p.n[e.me] || !e.b.parked(e.me) && !p.refused[e.me] {
		return Frame{}, false
	}
	t.park = p.n[e.me]
	n := NoticeParked
	if p.refused[e.me] {
		n = NoticeParkFull
	}
	return hopNotice(n, p.words[e.me]), true // the PARK it answers is the last word read
}

// pauseTell is the notice of the other end's pause a carrier of this end owes
// before the pairing, or none: the state first on a carrier, then each
// change. After the pairing only the other end's sealed word counts. r.mu
// held.
func (e *RelayEnd) pauseTell(t *peerTold) (Frame, bool) {
	b, p := e.b, 1-e.me
	if b.claimed.IsZero() || b.paired() || t.pause == b.pause.gen[p] || e.holds() {
		return Frame{}, false
	}
	t.pause = b.pause.gen[p]
	if !b.parked(p) { // first on a carrier too: the one before may have died with it
		return hopNotice(NoticePeerPaused, 0), true
	}
	left := max(b.pause.until[p].Sub(e.r.now()), time.Millisecond)
	return hopNotice(NoticePeerPaused, uint64(left/time.Millisecond)), true // #nosec G115 -- positive
}

// wordsRead is NoticeWords for this end.
func (e *RelayEnd) wordsRead() Frame {
	e.r.mu.Lock()
	defer e.r.mu.Unlock()
	return hopNotice(NoticeWords, e.b.pause.words[e.me])
}
