// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"time"
)

// The party's side of a pause (park.go; spec/SharePark.tla).

// parkState is what a mailbox knows of the two ends' pauses. Its own timers
// take PeerLeftAfter's place while either end is paused.
type parkState struct {
	mu     sync.Mutex
	mine   bool          // this side said PARK and not BACK yet
	since  time.Time     // when it said PARK, on the wall clock: the other may stand while the device sleeps
	back   time.Time     // when it said BACK last
	theirs bool          // the other side's PARK was read, its BACK not yet
	rest   time.Duration // what was left of the other side's pause as this side paused
	left   time.Duration // what t was started with
	run    time.Time     // and when
	t      *time.Timer   // ends the share: the other side's pause, or this one's, ran out
	gen    uint64        // drops a timer stopped too late
	told   bool          // over closed
	over   chan struct{}
	// Before the pairing (spec/SharePark.tla Open).
	word    bool          // theirs is the relay's word, not the other side's own
	heard   time.Duration // the pauses the relay told of so far, while this side ran
	pback   time.Time     // when it said last that the other side is back
	paired  bool          // the pairing is through: the relay's word counts no more
	proved  bool          // this side's CONFIRM went: a pause is said by a sealed word
	awake   chan struct{} // open while this side is paused
	saying  sync.Mutex    // say's calls, in their order
	say     func(left time.Duration)
	turn    chan struct{} // one slot: a frame of the pairing, or PARK or BACK, goes at a time
	reading *clientCarrier
	answer  chan error    // the relay's answer to PARK (one slot)
	woke    chan struct{} // the app is back: the next carrier is opened at once (one slot)
}

// waits: a carrier that broke at since is still opened again: within Abandon
// of the break, or of this side's return, and at any time while it is
// paused, whose own timer ends that.
func (p *parkState) waits(since time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mine || time.Since(latest(since, p.back)) <= Abandon
}

func (p *parkState) any() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.mine || p.theirs }
func (p *parkState) ran() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.told }

// outlasted: this side was away for ParkFor or longer until now, or until
// less than Abandon ago.
func (p *parkState) outlasted() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	end := time.Now()
	if !p.mine {
		if p.back.IsZero() || end.Sub(p.back) > Abandon {
			return false
		}
		end = p.back
	}
	return end.Round(0).Sub(p.since) >= ParkFor
}

// arm runs the pause's timer for d. p.mu held.
func (p *parkState) arm(d time.Duration) {
	p.disarm()
	if p.told {
		return
	}
	p.left, p.run = d, time.Now()
	g := p.gen
	p.t = time.AfterFunc(d, func() { p.end(g) })
}

// disarm stops the timer. p.mu held.
func (p *parkState) disarm() {
	if p.t != nil {
		p.t.Stop()
		p.t = nil
	}
	p.gen++
}

// stop ends the state's timer with its mailbox.
func (p *parkState) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.disarm()
}

// end is the timer g firing: the share ends (HTTPMailbox.run).
func (p *parkState) end(g uint64) {
	p.mu.Lock()
	if g != p.gen || p.told {
		p.mu.Unlock()
		return
	}
	p.told = true
	close(p.over)
	c := p.reading
	p.mu.Unlock()
	if c != nil {
		c.kill()
	}
}

// reads notes the carrier being read, which the pause's end cuts.
func (p *parkState) reads(c *clientCarrier) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reading = c
	if p.told {
		c.kill()
	}
}

// Parks: the relay holds this share while an end is paused.
func (m *HTTPMailbox) Parks() bool { return m.parks }

// parked notes this side's PARK (on) or BACK. The other end's 20 s stand
// meanwhile, and so does its own pause's timer: they count the time this
// side runs (spec/SharePark.tla Freeze, Return). This side's own pause is
// bounded by ParkFor from its PARK, on this device's clock too.
func (m *HTTPMailbox) parked(on bool) {
	p := &m.pause
	long := false // back after a while: the carrier may be dead with nobody having said so
	p.mu.Lock()
	switch {
	case on == p.mine:
		p.mu.Unlock()
		return
	case on:
		p.mine, p.since, p.awake = true, time.Now().Round(0), make(chan struct{})
		if p.theirs {
			p.rest = max(p.left-time.Since(p.run), 0)
			p.hold()
		}
		p.arm(ParkFor)
	default:
		close(p.awake)
		long = time.Now().Round(0).Sub(p.since) >= PeerLeftAfter
		p.mine, p.back = false, time.Now()
		p.disarm()
		if p.theirs { // at least PeerLeftAfter to read a BACK that waits at the relay, once a pause
			p.arm(max(p.rest, PeerLeftAfter))
		}
	}
	c := p.reading
	p.mu.Unlock()
	if long {
		if c != nil {
			c.kill()
		}
		select {
		case p.woke <- struct{}{}:
		default:
		}
	}
	m.peerAgain()
}

// peerParked notes the other side's PARK (on) or BACK, once its sealed word
// was opened.
func (m *HTTPMailbox) peerParked(on bool) {
	p := &m.pause
	p.mu.Lock()
	p.theirs = on
	if !on {
		p.pback = time.Now() // a wait for this side's next frame starts again (waitBy)
	}
	switch {
	case p.mine && on:
		p.rest = ParkFor
	case p.mine:
	case on:
		p.arm(ParkFor)
	default:
		p.disarm()
	}
	p.mu.Unlock()
	m.peerAgain()
}

// hold adds the time of the relay's word that this side waited through.
// p.mu held.
func (p *parkState) hold() {
	if p.word {
		p.heard += time.Since(p.run)
	}
}

// peerPaused takes the relay's word of the other side's pause before the
// pairing (NoticePeerPaused): left is how long it may still last, 0: it is
// over. Whatever the relay says, and however often, this side waits ParkFor
// in all for it (spec/SharePark.tla Told, HeldBound).
func (m *HTTPMailbox) peerPaused(left time.Duration) {
	p := &m.pause
	p.saying.Lock()
	defer p.saying.Unlock()
	p.mu.Lock()
	if p.paired || p.told || left <= 0 && !p.theirs {
		p.mu.Unlock()
		return
	}
	if p.theirs && !p.mine {
		p.hold()
	}
	p.theirs, p.word = left > 0, left > 0
	left = min(left, max(ParkFor-p.heard, 0))
	switch {
	case !p.theirs:
		p.pback = time.Now()
		if !p.mine {
			p.disarm()
		}
	case p.mine:
		p.rest = left
	default:
		p.arm(left)
	}
	f := p.say
	p.mu.Unlock()
	m.peerAgain()
	if f != nil {
		f(left)
	}
}

// PeerPaused gives f what the relay says of the other side's pause before
// the two paired: how long it may still last, 0: it is over; at once when one
// is on. f returns soon.
func (m *HTTPMailbox) PeerPaused(f func(left time.Duration)) {
	p := &m.pause
	p.saying.Lock()
	defer p.saying.Unlock()
	p.mu.Lock()
	p.say = f
	on := p.theirs && p.word
	p.mu.Unlock()
	if on {
		f(max(m.PauseLeft(), time.Millisecond))
	}
}

// pairs: the two ends proved the code to each other. From here on only the
// other end's sealed word pauses it.
func (m *HTTPMailbox) pairs() {
	p := &m.pause
	p.mu.Lock()
	p.paired = true
	if p.word {
		p.theirs, p.word = false, false
		if !p.mine {
			p.disarm()
		}
	}
	p.mu.Unlock()
	m.peerAgain()
}

// waitedFrom is where the bound of a wait that began at start counts from:
// the last end of a pause of either side since, on the clock now; stands: a
// side is paused (spec/SharePark.tla WaitOver).
func (m *HTTPMailbox) waitedFrom(start time.Time, now func() time.Time) (from time.Time, stands bool) {
	p := &m.pause
	p.mu.Lock()
	defer p.mu.Unlock()
	if last := latest(p.back, p.pback); !last.IsZero() {
		start = latest(start, now().Add(-time.Since(last)))
	}
	return start, p.mine || p.theirs
}

// awakeFor is how long ago this side's last pause ended; stands: it is
// paused now, ever: it was before.
func (m *HTTPMailbox) awakeFor() (d time.Duration, stands, ever bool) {
	p := &m.pause
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Since(p.back), p.mine, !p.back.IsZero()
}

// sendAwake is mb's Send (m, or the caller's over it) for a frame of the pairing: none goes while this side is
// paused, and a PARK goes before or after it, never beside it.
func (m *HTTPMailbox) sendAwake(ctx context.Context, mb Mailbox, f Frame) error {
	p := &m.pause
	for {
		if err := lock(ctx, p.turn); err != nil {
			return err
		}
		p.mu.Lock()
		mine, awake := p.mine, p.awake
		p.mu.Unlock()
		if !mine {
			err := mb.Send(ctx, f)
			if err == nil && f.Kind == FrameConfirm {
				p.mu.Lock()
				p.proved = true
				p.mu.Unlock()
			}
			<-p.turn
			return err
		}
		<-p.turn
		select {
		case <-awake:
		case <-m.ended:
			return m.endErr()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// ErrPairing: this side already proved the code, so its pause is a sealed
// word's to say, once the pairing is through (Session.Park).
var ErrPairing = errors.New("the share is pairing just now")

// Park says that this side's phone is about to suspend the app before the
// two sides paired: Session.Park with nothing sealed, to the relay alone. A
// receiver can only while it waits for a paused sender.
func (m *HTTPMailbox) Park(ctx context.Context) error {
	if !m.parks {
		return errNoPark
	}
	p := &m.pause
	if err := lock(ctx, p.turn); err != nil {
		return err
	}
	defer func() { <-p.turn }()
	p.mu.Lock()
	proved := p.proved
	p.mu.Unlock()
	if proved {
		return ErrPairing
	}
	return m.sayPark(ctx, func() error { return m.Send(ctx, Frame{Kind: FramePark}) })
}

// Back ends Park's pause.
func (m *HTTPMailbox) Back(ctx context.Context) error {
	p := &m.pause
	if err := lock(ctx, p.turn); err != nil {
		return err
	}
	defer func() { <-p.turn }()
	m.parked(false)
	return m.Send(ctx, Frame{Kind: FrameBack})
}

// sayPark pauses this side, says so with say and waits for the relay's
// answer.
func (m *HTTPMailbox) sayPark(ctx context.Context, say func() error) error {
	select {
	case <-m.pause.answer: // an earlier pause's
	default:
	}
	m.parked(true)
	if err := say(); err != nil {
		return err
	}
	select {
	case err := <-m.pause.answer:
		return err
	case <-m.ended:
		return m.endErr()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// boxOf is mb, or the mailbox under the caller's (Under), as the relay's
// box; nil: another.
func boxOf(mb Mailbox) *HTTPMailbox {
	if u, ok := mb.(interface{ Under() Mailbox }); ok {
		mb = u.Under()
	}
	m, _ := mb.(*HTTPMailbox)
	return m
}

// peerAgain judges what the relay said last of the other end's carriers
// again, as a pause begins or ends.
func (m *HTTPMailbox) peerAgain() {
	m.pmu.Lock()
	defer m.pmu.Unlock()
	if m.pc != nil {
		m.peerSaid(m.pc, m.pdet)
	}
}

// PauseLeft is how long the other side's pause still lasts at most (0: it is
// not paused).
func (m *HTTPMailbox) PauseLeft() time.Duration {
	p := &m.pause
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case !p.theirs:
		return 0
	case p.mine:
		return p.rest
	}
	return max(p.left-time.Since(p.run), 0)
}

// parkNotice takes the relay's answer to PARK, its count of the words it
// read, first on a carrier without the hop's resume, and its word of the
// other side's pause before the pairing.
func (m *HTTPMailbox) parkNotice(c *clientCarrier, f Frame) {
	if len(f.Body) != 9 {
		return
	}
	n := binary.BigEndian.Uint64(f.Body[1:])
	var err error
	switch Notice(f.Body[0]) {
	case NoticePeerPaused:
		m.peerPaused(time.Duration(min(n, uint64(ParkFor/time.Millisecond))) * time.Millisecond) // #nosec G115 -- at most ParkFor
		return
	case NoticeWords:
		m.wordsAt(c, n)
		return
	case NoticeParked:
	case NoticeParkFull:
		err = ErrParkFull
	default:
		return
	}
	if n != m.words.sent() { // the answer to an earlier PARK
		return
	}
	select {
	case m.pause.answer <- err:
	default:
	}
}

// wordKeep keeps the sealed words sent, for a carrier without the hop's
// resume: a cut loses those the relay did not read, and the next word would
// then leave a gap in their numbers.
type wordKeep struct {
	mu   sync.Mutex
	base uint64  // the words before q[0]: read by the relay, or dropped
	q    []Frame // those it may not have
}

// keepWords is the most words kept: hours of them (a word is a few bytes).
const keepWords = 4096

// sent is how many words were sent.
func (k *wordKeep) sent() uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.base + uint64(len(k.q))
}

// add keeps f, a sealed word about to be written. One that goes on a resumed
// carrier is the hop's to resend: it is only counted.
func (k *wordKeep) add(f Frame, keep bool) {
	if f.Kind != FrameWord && !parkFrame(f.Kind) {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !keep {
		k.base, k.q = k.base+uint64(len(k.q))+1, nil
		return
	}
	k.q = append(k.q, Frame{f.Kind, slices.Clone(f.Body)})
	if len(k.q) > keepWords {
		k.q, k.base = k.q[1:], k.base+1
	}
}

// after drops the first n words, read by the relay, and is the rest; false:
// a word the relay lacks is kept no more.
func (k *wordKeep) after(n uint64) ([]Frame, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if n < k.base {
		return nil, false
	}
	k.q = k.q[min(n-k.base, uint64(len(k.q))):]
	k.base = n
	return slices.Clone(k.q), true
}

// wordsAt takes the relay's count of the words it read, writes those it
// lacks again and makes c the current carrier: no Send writes before them.
func (m *HTTPMailbox) wordsAt(c *clientCarrier, n uint64) {
	if !c.asks {
		return
	}
	c.asks = false
	fs, ok := m.words.after(n)
	if !ok {
		m.gapOnce.Do(func() { close(m.gap) })
		c.kill()
		return
	}
	go func() { // c is read meanwhile: the relay may wait for this side
		c.wmu.Lock()
		var err error
		for _, f := range fs {
			if err == nil {
				err = WriteFrame(c.w, f)
			}
		}
		if err == nil {
			err = c.w.Flush()
		}
		c.wmu.Unlock()
		if err != nil {
			c.kill()
			return
		}
		m.publish(c)
	}()
}

// publish makes c the current carrier unless it died.
func (m *HTTPMailbox) publish(c *clientCarrier) {
	m.cmu.Lock()
	defer m.cmu.Unlock()
	select {
	case <-c.dead: // run is past it
		return
	default:
	}
	m.cur = c
	close(m.upd)
	m.upd = make(chan struct{})
}

// parker is a mailbox whose relay holds paused shares.
type parker interface {
	Parks() bool
	parked(on bool)
	peerParked(on bool)
}

// parker is the session's mailbox, or the one under the caller's (Under), as
// one that knows pauses.
func (s *Session) parker() (parker, bool) {
	mb := s.mb
	if u, ok := mb.(interface{ Under() Mailbox }); ok {
		mb = u.Under()
	}
	p, ok := mb.(parker)
	return p, ok
}

// CanPark: the relay holds this share while an end is paused, and the other
// end knows a pause (its mark in the pairing).
func (s *Session) CanPark() bool {
	p, ok := s.parker()
	return ok && p.Parks() && s.peerParks
}

// Park says that this side's phone is about to suspend the app: the sealed
// word PARK, and the relay's answer to it. nil: the relay holds the share
// for ParkFor; ErrParkFull: it does not; ctx's end: not known, and the
// share is paused all the same (its other end hears of it, or takes this one
// as gone). No other word goes until Back.
func (s *Session) Park(ctx context.Context) error {
	p, ok := s.parker()
	if !ok || !p.Parks() {
		return errNoPark
	}
	say := func() error { return s.sendWord(ctx, FramePark, parkWord) }
	if m, relayed := p.(*HTTPMailbox); relayed {
		return m.sayPark(ctx, say)
	}
	p.parked(true)
	return say()
}

// Back ends this side's pause: the app runs again.
func (s *Session) Back(ctx context.Context) error {
	p, ok := s.parker()
	if !ok || !p.Parks() {
		return errNoPark
	}
	p.parked(false)
	return s.sendWord(ctx, FrameBack, backWord)
}

// The words of a pause, as core/pair's channel frames them (sessionPair): a
// type and no body.
var parkWord, backWord = []byte("\x04PARK"), []byte("\x04BACK")

// WordPark and WordBack are their types on Pair's channel.
const (
	WordPark = "PARK"
	WordBack = "BACK"
)

// peerPause tells the mailbox of a pause's word that was opened: its own 20 s
// for the other end stand until BACK.
func (s *Session) peerPause(w []byte) {
	p, ok := s.parker()
	if !ok {
		return
	}
	switch string(w) {
	case string(parkWord):
		p.peerParked(true)
	case string(backWord):
		p.peerParked(false)
	}
}

// errNotTaken is a Send whose ctx ended before a carrier was there: the
// frame went nowhere and will not go by itself.
var errNotTaken = errors.New("anonshare: no connection to the relay took the frame")

// notTaken is a ctx's end as errNotTaken.
type notTaken struct{ error }

func (e notTaken) Unwrap() error        { return e.error }
func (e notTaken) Is(target error) bool { return target == errNotTaken }
