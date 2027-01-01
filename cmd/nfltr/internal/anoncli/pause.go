// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pair"
	"github.com/nfltr/nfltr/send/share"
)

// A phone that suspends the app does not end the share (relaycore
// spec/SharePark.tla). When both ends and the
// relay know a pause (anonshare.Session.CanPark), the app says that it is
// about to be suspended (Pause) and that it runs again (Resume). Between the two,
// neither side has a data session, waits for one or says a word on the
// box; the stall's notice and the receive's outage stand still. The
// receiver keeps what it verified and opens its sessions again from there.
// The relay and the other side end the share by themselves once a pause
// lasts anonshare.ParkFor.
//
// Before the two sides paired the relay alone is told
// (anonshare.HTTPMailbox.Park): the code a person leaves the app to pass on
// stays good, whoever enters it hears that the sender is paused, and the two
// pair once it is back. The receiver may leave meanwhile too. A sender that
// is back registers its address with the relay again, maybe after the two
// paired: until then the relay knows no such address, a miss as any other
// of the receive's opens (send/xfer reopens), its first one too.
//
// A receiver that had every file when a pause cut the last session says so
// over the box (recKept): the relay holds the word for a paused sender.

// ErrPausedTooLong is a share that ended because one side's phone kept the
// app suspended for more than anonshare.ParkFor: this side's (Mine), or
// the other's. A receive keeps what it verified (ErrKept).
type ErrPausedTooLong struct{ Mine bool }

func (e ErrPausedTooLong) Error() string {
	if e.Mine {
		return "this device paused the app for more than 10 minutes, so the share stopped"
	}
	return "the other device was paused for more than 10 minutes, so the share stopped"
}
func (ErrPausedTooLong) Unwrap() error { return anonshare.ErrPauseOver }

// pausing is a share's pauses as one side knows them.
type pausing struct {
	turn   sync.Mutex // one Pause or Resume at a time; never held by the share itself
	mu     sync.Mutex
	box    *anonshare.HTTPMailbox // the share's (before)
	mb     *anonshare.HTTPMailbox // box, until the two sides paired (before)
	s      *anonshare.Session     // set once they did and can pause (allow)
	ready  chan struct{}          // closed as they paired
	gets   bool                   // the receiver's side
	early  bool                   // the pause under way began before that
	said   bool                   // tell heard of the other side's pause before that
	e      *env
	ch     pair.Channel
	pulse  *share.Pulse
	tell   NetFunc
	still  bool // the transfer waits for nothing from the network: every byte is in, or work on what is held
	saying bool // Pause is under way: no other word goes
	mine   bool // this side's phone suspends the app
	theirs bool // the other side said that it is paused
	n      int  // pauses so far
	since  time.Time
	back   time.Time
	from   time.Time     // when the pause under way began
	all    time.Duration // the pauses that ended, together
	run    chan struct{} // open during a pause; closed when it ends
	cuts   map[*func()]struct{}
}

// before lets this side pause a share at mb before the two sides paired.
func (p *pausing) before(e *env, mb box, recv bool) {
	m, ok := mb.(*anonshare.HTTPMailbox)
	if !ok || !m.Parks() { // a local share's, or an older relay's
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.e, p.box, p.mb, p.ready, p.gets = e, m, m, make(chan struct{}), recv
}

// listen gives tell the other side's pauses from here on, one that is on at
// once.
func (p *pausing) listen(tell NetFunc) {
	p.mu.Lock()
	p.tell = tell
	mb, on := p.mb, p.theirs
	p.mu.Unlock()
	if on && tell != nil {
		tell(ReasonPeerPaused)
	}
	if mb != nil {
		mb.PeerPaused(func(left time.Duration) { p.word(left > 0) })
	}
}

// word is the relay's word of the other side's pause, before the two paired.
func (p *pausing) word(on bool) {
	p.mu.Lock()
	tell, was := p.tell, p.said
	p.said = on
	p.mu.Unlock()
	if on == was {
		return
	}
	r := ReasonPeerBack
	switch {
	case on && p.gets:
		r = ReasonSenderPaused
	case on:
		r = ReasonPeerPaused
	}
	debugf("network: %s", r)
	if tell != nil {
		tell(r)
	}
}

// allow lets the share be paused from here on by a sealed word, with ch's
// session s: the two sides paired.
func (p *pausing) allow(e *env, s *anonshare.Session, ch pair.Channel) {
	p.word(false) // both are here
	p.mu.Lock()
	defer p.mu.Unlock()
	if s.CanPark() {
		p.e, p.s, p.ch = e, s, ch
	}
	if p.mb != nil {
		p.mb = nil
		close(p.ready)
	}
}

// quiet: this side says nothing on the box: a side is paused, or this one
// is about to be.
func (p *pausing) quiet() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.saying || p.mine || p.theirs
}

// count is how many pauses there were.
func (p *pausing) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

// spent is whether a side is paused and how long the pauses took together
// (xfer.Receiving.Paused).
func (p *pausing) spent() (bool, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mine || p.theirs {
		return true, p.all + time.Since(p.from)
	}
	return false, p.all
}

// set changes who is paused. The first pause cuts what runs; the end of the
// last lets it run again. p.mu is not held.
func (p *pausing) set(change func()) {
	p.mu.Lock()
	was := p.mine || p.theirs
	change()
	is := p.mine || p.theirs
	var cuts []func()
	switch {
	case is && !was:
		p.n++
		p.from, p.run = time.Now(), make(chan struct{})
		for c := range p.cuts {
			cuts = append(cuts, *c)
		}
		p.pulse.Stop()
	case was && !is:
		p.all += time.Since(p.from)
		close(p.run)
		if !p.still {
			p.pulse.Start()
		}
	}
	p.mu.Unlock()
	for _, c := range cuts {
		c()
	}
}

// during runs cut, soon and from another goroutine, when a pause begins (at
// once: one is on), until stop.
func (p *pausing) during(cut func()) (stop func()) {
	k := &cut
	p.mu.Lock()
	if p.cuts == nil {
		p.cuts = map[*func()]struct{}{}
	}
	p.cuts[k] = struct{}{}
	now := p.mine || p.theirs
	p.mu.Unlock()
	if now {
		cut()
	}
	return func() {
		p.mu.Lock()
		delete(p.cuts, k)
		p.mu.Unlock()
	}
}

// wait returns once no side is paused.
func (p *pausing) wait(ctx context.Context) error {
	for {
		p.mu.Lock()
		on, run := p.mine || p.theirs, p.run
		p.mu.Unlock()
		if !on {
			return ctx.Err()
		}
		select {
		case <-run:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// moving starts (on) or stops the pulse as the transfer needs the network
// or not; during a pause it stands.
func (p *pausing) moving(pulse *share.Pulse, on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pulse, p.still = pulse, !on
	switch {
	case !on:
		pulse.Stop()
	case !p.mine && !p.theirs:
		pulse.Start()
	}
}

// heard takes the other side's word t: true, it was a pause's.
func (p *pausing) heard(t pair.RecType) bool {
	p.mu.Lock()
	can, tell := p.s != nil, p.tell
	p.mu.Unlock()
	if !can || t != anonshare.WordPark && t != anonshare.WordBack {
		return false
	}
	if tell == nil {
		tell = func(string) {}
	}
	if t == anonshare.WordPark {
		p.set(func() { p.theirs = true }) // the pulse says nothing after it
		debugf("network: %s", ReasonPeerPaused)
		tell(ReasonPeerPaused)
		return true
	}
	debugf("network: %s", ReasonPeerBack)
	tell(ReasonPeerBack)
	p.set(func() { p.theirs = false })
	return true
}

// recv is ch's next word that is not a pause's.
func (p *pausing) recv(ctx context.Context, ch pair.Channel) (pair.RecType, []byte, error) {
	for {
		t, b, err := ch.Recv(ctx)
		if err != nil {
			return t, b, p.over(err)
		}
		if !p.heard(t) {
			return t, b, nil
		}
	}
}

// over is err, an ErrPauseOver saying whose pause it was.
func (p *pausing) over(err error) error {
	if !errors.Is(err, anonshare.ErrPauseOver) || errors.As(err, new(ErrPausedTooLong)) {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	end := p.back
	if p.mine {
		end = time.Now().Round(0)
	}
	return ErrPausedTooLong{Mine: end.Sub(p.since) >= anonshare.ParkFor}
}

// left is how long the other side's pause still lasts at most.
func (p *pausing) left(mb box) time.Duration {
	if m, ok := mb.(*anonshare.HTTPMailbox); ok {
		return m.PauseLeft()
	}
	return 0
}

// park says that this side is about to be suspended, as the share stands:
// to the relay alone, or once the two sides paired by a sealed word. early:
// the former.
func (p *pausing) park(ctx context.Context) (early bool, err error) {
	p.mu.Lock()
	s, mb, ready, gets := p.s, p.mb, p.ready, p.gets
	p.mu.Unlock()
	if s != nil {
		return false, s.Park(ctx)
	}
	err = mb.Park(ctx)
	if err == nil || ctx.Err() != nil {
		return true, err
	}
	// A receiver is refused when the sender is there again, or it said its
	// part of the pairing already: they pair within a moment.
	switch {
	case errors.Is(err, anonshare.ErrPairing):
	case errors.Is(err, anonshare.ErrParkFull) && gets:
		_ = mb.Back(ctx)
	default:
		return true, err
	}
	wait, done := context.WithTimeout(ctx, suspendWait/2)
	defer done()
	select {
	case <-ready:
	case <-wait.Done():
		return true, err
	}
	p.mu.Lock()
	s = p.s
	p.mu.Unlock()
	if s == nil {
		return true, err
	}
	return false, s.Park(ctx)
}

// pause is Outgoing.Pause and Incoming.Pause.
func (p *pausing) pause() bool {
	p.turn.Lock()
	defer p.turn.Unlock()
	p.mu.Lock()
	can, mine := p.s != nil || p.mb != nil, p.mine
	p.saying = can
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.saying = false
		p.mu.Unlock()
	}()
	if !can || mine {
		return mine
	}
	ctx, done := context.WithTimeout(context.Background(), suspendWait)
	defer done()
	at := time.Now().Round(0) // the wall clock: the device may sleep meanwhile
	early, err := p.park(ctx)
	if err != nil && ctx.Err() == nil { // refused, or the share is over
		debugf("this share cannot be paused: %v", err)
		return false
	}
	// The word is out, or waits for a connection: the other side heard it
	// before its sessions end.
	p.set(func() { p.mine, p.since, p.early = true, at, early })
	return true
}

// resume is Outgoing.Resume and Incoming.Resume.
func (p *pausing) resume() {
	p.turn.Lock()
	defer p.turn.Unlock()
	p.mu.Lock()
	s, mb, mine, early := p.s, p.mb, p.mine, p.early
	p.mu.Unlock()
	if !mine {
		return
	}
	p.e.dev.Changed() // its connections are from before the pause: checked, or dialed again, at once
	// It waits for a connection to the relay; the share's end ends it, and
	// the share's own read says how it ended.
	back := mb.Back // of a pause that began before the pairing: there was none since, as this side proves the code itself
	if !early {
		back = s.Back
	}
	if err := back(context.Background()); err != nil {
		debugf("the pause's end could not be said: %v", err)
	}
	p.set(func() { p.mine, p.back = false, time.Now().Round(0) })
}

// Pause says that this device's phone is about to suspend the app: the
// share waits up to anonshare.ParkFor for Resume, and the other side is
// told. A share nobody entered the code of can be paused too: the code stays
// good. false: this share cannot be paused (the relay or the other side does
// not know how, or the relay holds no more): Suspend ends it. It returns
// within suspendWait.
func (o *Outgoing) Pause() bool { return o.pause.pause() }

// Resume ends Pause: the app runs again. It returns once the relay was
// told, or the share ended: not for a user's thread.
func (o *Outgoing) Resume() { o.pause.resume() }

// PauseLeft is how long the other device may still stay paused (0: it is
// not).
func (o *Outgoing) PauseLeft() time.Duration { return o.pause.left(o.mb) }

// Claiming is a claim under way (Claim): its Pause, Resume and PauseLeft
// work from the moment the code is taken, and go on as the Incoming's.
type Claiming struct {
	// OnNetwork is told ReasonSenderPaused while the sender the code is from is
	// paused, so that the claim waits for it, and ReasonPeerBack (set before
	// Claim; may be nil).
	OnNetwork NetFunc
	pause     pausing
}

// Pause is Outgoing.Pause at a receiver that waits for a paused sender. false:
// the claim is not there yet, or its sender is not paused.
func (c *Claiming) Pause() bool { return c.pause.pause() }

// Resume ends Pause.
func (c *Claiming) Resume() { c.pause.resume() }

// PauseLeft is how long the sender may still stay paused (0: it is not).
func (c *Claiming) PauseLeft() time.Duration {
	c.pause.mu.Lock()
	mb := c.pause.box
	c.pause.mu.Unlock()
	if mb == nil {
		return 0
	}
	return mb.PauseLeft()
}

// Pause is Outgoing.Pause at the receiver, which keeps what it verified.
func (in *Incoming) Pause() bool { return in.pause.pause() }

// Resume is Outgoing.Resume at the receiver.
func (in *Incoming) Resume() { in.pause.resume() }

// PauseLeft is Outgoing.PauseLeft at the receiver.
func (in *Incoming) PauseLeft() time.Duration { return in.pause.left(in.mb) }
