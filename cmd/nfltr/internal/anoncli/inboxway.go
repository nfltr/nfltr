// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

// How a send gets to an inbox (send/spec/OwnInbox.tla
// Direct, Late, Asked, Claim). An address with an account behind it takes the
// session over the relay at once. One with none takes direct paths only: where
// none forms in time, the send asks the machine by a small message, which opens
// a share for this very transfer, and goes on through that. The machine always
// opens it and the sender always claims it, so neither waits for the other.

// directFirst is how long a session waits for its direct path before the
// machine is asked for a share beside it. On most networks a path that can form
// has by then.
const directFirst = 5 * time.Second

// askAgain is the wait after a question that got no share, twice as long after
// each up to askMost: the relay carries little for such an address.
const (
	askAgain = 3 * time.Second
	askMost  = 15 * time.Second
)

// shareStill is how long nothing must have landed for a share's sessions to end
// with it. The relay says that the machine left once it was gone for 20 s, which
// a bad line can be too, and a session that found a direct path meanwhile goes
// on without the share: one that moves is left alone.
const shareStill = 10 * time.Second

// inboxWay opens the sessions of one send.
type inboxWay struct {
	e      *env
	d      sessionDialer
	grant  push.Grant
	id     [16]byte     // the transfer's
	left   func() int64 // bytes the inbox does not have yet
	target nfnet.Target // the inbox's own address
	mode   nfnet.DirectMode
	take   func(context.Context) error // gets a share (nil: share), a test's own
	code   askFunc                     // asks for one on a small message (nil: grant.AskShare, AskSharePass)
	still  func() time.Duration        // for how long nothing has landed (nil: it moves)
	pass   *sharePass                  // this device's, for a paired one's share (from nil: none)
	most   int64                       // what a relay carries with it
	asks   chan struct{}               // held by whoever asks with pass, or settles it
	one    chan struct{}               // held by the session that looks for a way: the others take the one it found

	mu     sync.Mutex
	direct bool // the last session at the address opened
	cut    bool // it had opened before, and then did not in time
	via    *inboxVia
	none   bool  // the address has no account behind it
	no     error // the machine's refusal, with no direct path: every session's
	used   bool  // the send used the pass of its share up, this device's or the machine's
	came   int64 // the bytes of its files that came complete by the relay
	second bool  // the last share came by the second question: a pass may have opened it
	closed bool
}

// askFunc asks on rw for the code of a share for left bytes. again: once more, after
// push.ErrMayLend, with pass or none.
type askFunc func(rw io.ReadWriter, left int64, again bool, pass []byte) (string, error)

// askShare is the askFunc of a send into the inbox.
func (w *inboxWay) askShare(rw io.ReadWriter, left int64, again bool, pass []byte) (string, error) {
	if again {
		return w.grant.AskSharePass(rw, w.id, left, pass)
	}
	return w.grant.AskShare(rw, w.id, left)
}

// inboxVia is a share the send claimed.
type inboxVia struct {
	s      *anonshare.Session
	mb     *anonshare.HTTPMailbox
	target nfnet.Target
	gone   chan struct{} // closed once the share ended
	open   []nf1Session  // the sessions at it, under inboxWay.mu
}

// errShareOver is a session at a share that ended: another way is looked for.
var errShareOver = errors.New("the share this went through ended")

// open opens one session of the send, on whichever way there is.
func (w *inboxWay) open(ctx context.Context, extra bool) (nf1Session, error) {
	if !w.d.beside() { // a page has one session at once: none to ask with
		return w.dial(ctx, extra)
	}
	if c, ok, err := w.known(ctx, extra); ok {
		return c, err
	}
	select {
	case w.one <- struct{}{}:
		defer func() { <-w.one }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if c, ok, err := w.known(ctx, extra); ok { // found meanwhile
		return c, err
	}
	after := directFirst
	if w.isCut() { // it was waited for already
		after = 0
	}
	return w.find(ctx, extra, after)
}

// known opens a session on the way that the last one took, if there is one.
func (w *inboxWay) known(ctx context.Context, extra bool) (nf1Session, bool, error) {
	w.mu.Lock()
	direct, v, no := w.direct, w.via, w.no
	w.mu.Unlock()
	if no != nil {
		return nil, true, no
	}
	if v != nil {
		c, _, err := w.d.dial(ctx, v.target, w.mode, extra, nil)
		if nfnet.CodeOf(err) == nfnet.CodeNotFound { // never the machine's: its own address says that
			w.over(v)
			w.e.drains.Go(func() { v.end(false, 0) }) // or the machine keeps it for a send that has left it
			err = errShareOver
		}
		if err == nil {
			w.mu.Lock()
			v.open = append(v.open, c)
			w.mu.Unlock()
		}
		return c, true, err
	}
	if !direct {
		return nil, false, nil
	}
	soon, cancel := context.WithTimeout(ctx, directFirst) // the path may have died since
	defer cancel()
	c, err := w.dial(soon, extra)
	if err != nil && ctx.Err() == nil && (soon.Err() != nil || errors.Is(err, nf1.ErrDirectRequired)) {
		w.mu.Lock()
		w.cut = true
		w.mu.Unlock()
		return nil, false, nil
	}
	return c, true, err
}

func (w *inboxWay) isCut() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.cut }

// dial opens a session at the inbox's own address.
func (w *inboxWay) dial(ctx context.Context, extra bool) (nf1Session, error) {
	c, _, err := w.d.dial(ctx, w.target, w.mode, extra, nil)
	w.mu.Lock()
	w.direct = err == nil
	w.cut = w.cut && err != nil
	w.none = w.none || err == nil && noAccount(c) || errors.Is(err, nf1.ErrDirectRequired)
	w.mu.Unlock()
	return c, err
}

// refused is why, for this session and the ones after it.
func (w *inboxWay) refused(why error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.no = why
	return why
}

// account is whether the inbox's address has an account behind it, as far as
// this send saw.
func (w *inboxWay) account() bool { w.mu.Lock(); defer w.mu.Unlock(); return !w.none }

// answers is whether a question beside the send can tell that the machine is
// there: with no account behind the address it takes a share, and find asks by
// itself until there is one.
func (w *inboxWay) answers() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.none || w.via != nil
}

// find opens a session at the inbox's address, and asks for a share once that
// took longer than after.
func (w *inboxWay) find(ctx context.Context, extra bool, after time.Duration) (nf1Session, error) {
	type opened struct {
		c   nf1Session
		err error
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	first := make(chan opened, 1)
	go func() {
		c, err := w.dial(dctx, extra)
		first <- opened{c, err}
	}()
	drop := func() { // a session that opened after another way was taken
		cancel()
		w.e.drains.Go(func() {
			if o := <-first; o.err == nil {
				_ = o.c.Reset()
			}
		})
	}
	take := w.take
	if take == nil {
		take = w.share
	}
	shares := make(chan error, 1) // of the last question
	wait := time.NewTimer(after)
	defer wait.Stop()
	asking, noPath, again := false, error(nil), askAgain
	ask := func() {
		if !asking {
			asking = true
			go func() { shares <- take(dctx) }()
		}
	}
	for {
		select {
		case o := <-first:
			if !errors.Is(o.err, nf1.ErrDirectRequired) {
				if asking { // its answer is not needed: a share it opened stays for the next session
					cancel()
					w.e.drains.Go(func() { <-shares })
				}
				return o.c, o.err
			}
			first, noPath = nil, o.err
			ask()
		case <-wait.C:
			ask()
		case err := <-shares:
			asking = false
			var no *xfer.Refusal
			switch {
			case err == nil:
				if c, ok, err := w.known(ctx, extra); ok {
					if noPath == nil {
						drop()
					}
					return c, err
				}
				err = errShareOver // already: ask again
			case errors.As(err, &no) && noPath != nil: // neither way: the machine's word on it
				return nil, w.refused(err)
			case errors.As(err, &no) && inboxOver(no.Word): // on any way
				drop()
				return nil, w.refused(err)
			case errors.As(err, &no): // the direct path may still come
				noPath = err
				select {
				case o := <-first:
					if errors.Is(o.err, nf1.ErrDirectRequired) {
						return nil, w.refused(err)
					}
					return o.c, o.err
				case <-ctx.Done():
					drop()
					return nil, w.refused(err)
				}
			}
			debugf("inbox: no way yet: %v", err)
			wait.Reset(again)
			again = min(2*again, askMost)
		case <-ctx.Done():
			if noPath == nil {
				drop()
			}
			return nil, ctx.Err()
		}
	}
}

// The words of an inbox's refusal that say that the permission itself is over.
const (
	InboxRevoked   = "revoked"
	InboxExpired   = "expired"
	InboxNotPaired = "not_paired"
	InboxOff       = "off" // for now: the pairing stands
)

func inboxOver(word string) bool {
	return word == InboxRevoked || word == InboxExpired || word == InboxNotPaired || word == InboxOff
}

// errNoShare is an inbox that opened none: it takes this over its address, or
// its relay cannot be reached from there.
var errNoShare = errors.New("the inbox opened no share now")

// ErrInboxRelay is an inbox's refusal (Refusal, an *xfer.Refusal) of a share for
// Left bytes, by a relay that carries Max of one at most here. NoPass: why this
// device, whose person has Plus, had no pass to lend (nil: it has no Plus, or
// lent one).
type ErrInboxRelay struct {
	Refusal   error
	Left, Max int64
	NoPass    error
}

func (e ErrInboxRelay) Error() string {
	switch {
	case e.NoPass != nil:
		return e.Refusal.Error() + " (Plus: " + e.NoPass.Error() + ")"
	case e.Left > e.Max:
		return fmt.Sprintf("the two found no direct path to each other, and %s are left to send, over the %s the relay carries. What arrived is kept: put both on the same Wi-Fi and send again, where any size goes", anonshare.Size(anonshare.Over(e.Left, e.Max)), anonshare.Size(e.Max))
	}
	return e.Refusal.Error()
}
func (e ErrInboxRelay) Unwrap() error { return e.Refusal }

// The words of an inbox's refusal of a share for the pass it was to open with.
const (
	InboxPassRefused = "pass_refused"   // the relay does not take it
	InboxPassHeld    = "pass_held"      // a relay that went away holds it
	InboxPassDown    = "pass_unchecked" // the issuer did not answer the relay
)

// question asks the machine one thing by a small message.
func (w *inboxWay) question(ctx context.Context, ask func(io.ReadWriter) (string, error)) (string, error) {
	c, err := w.d.message(ctx, w.target, true)
	if err != nil {
		return "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Reset() })
	code, err := ask(c)
	stop()
	w.e.drains.Go(func() { _ = c.Close() })
	return code, err
}

// askCode asks for a share as the free plan has it, and when that refuses once
// more with this device's pass, or with none (relaycore/spec/PlusLend.tla Ask,
// Lend, Bare). A pass that was lent is lent again with every later question of
// the send. One that another machine has now (LeavePass) is not lent here too.
func (w *inboxWay) askCode(ctx context.Context) (string, error) {
	ask := w.code
	if ask == nil {
		ask = w.askShare
	}
	if w.asks != nil {
		select {
		case w.asks <- struct{}{}:
			defer func() { <-w.asks }()
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	w.mu.Lock()
	closed := w.closed
	w.mu.Unlock()
	if closed { // the send is over, and settled its pass
		return "", errShareOver
	}
	left, most, sp := w.left(), MaxShare, w.pass
	if sp == nil {
		sp = &sharePass{}
	}
	if sp.held == nil || sp.at != w {
		code, err := w.question(ctx, func(rw io.ReadWriter) (string, error) { return ask(rw, left, false, nil) })
		if !errors.Is(err, push.ErrMayLend) {
			w.asked(false)
			return code, err
		}
		if sp.held != nil && sp.at != nil {
			return "", errNoShare
		}
		if left <= w.most && sp.have(ctx) {
			if sp.at = w; sp.lends != nil {
				sp.lends()
			}
		}
	}
	if sp.from != nil {
		most = max(most, w.most)
	}
	var pass []byte
	if sp.held != nil {
		pass = sp.held.Pass
	}
	code, err := w.question(ctx, func(rw io.ReadWriter) (string, error) { return ask(rw, left, true, pass) })
	w.asked(err == nil)
	if no, ok := errors.AsType[*xfer.Refusal](err); ok {
		switch no.Word {
		case InboxPassRefused:
			if sp.held != nil {
				sp.held.Refused = true
			}
		case InboxPassHeld, InboxPassDown:
		default:
			e := ErrInboxRelay{Refusal: err, Left: left, Max: most}
			if sp.held == nil && left <= w.most {
				e.NoPass = sp.why
			}
			err = e
		}
	}
	return code, err
}

func (w *inboxWay) asked(second bool) { w.mu.Lock(); defer w.mu.Unlock(); w.second = second }

// settle ends what the send does with passes (PlusLend.tla Finish): finished,
// it used the pass of its share up when it ended by the relay, or came by it
// complete with more than the free plan carries; else the pass is this device's
// as before. The rule is Outgoing.settlePass's. moved: bytes went in this run.
func (w *inboxWay) settle(finished, direct, moved bool, arrived int64) {
	w.asks <- struct{}{} // whoever asks still ends with its context
	defer func() { <-w.asks }()
	h := w.pass.held
	all := arrived
	if h != nil {
		all += h.Arrived
	}
	used := finished && (all > MaxShare || !direct && (moved || all > 0))
	w.mu.Lock()
	w.closed, w.used, w.came = true, used, arrived
	w.mu.Unlock()
	switch {
	case h == nil:
		return
	case used:
		w.pass.from.Drop(h)
		w.pass.held = nil
		return
	case finished:
		h.For, h.Arrived = "", 0
	default:
		h.Arrived = all
	}
	_ = w.pass.giveBack(nil) // not written, the store has it as it was when it was taken
}

// share asks the machine for a share and claims it.
func (w *inboxWay) share(ctx context.Context) error {
	code, err := w.askCode(ctx)
	if err != nil {
		return err
	}
	if code == "" {
		return errNoShare
	}
	v, err := claimInbox(ctx, w.e, w.target.Address.Relay, code)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		w.e.drains.Go(func() { v.end(false, 0) })
		return errShareOver
	}
	w.via = v
	debugf("inbox: goes on by a share")
	go func() { // #nosec G118 -- it outlives this call and ends with the share (v.end): the machine says nothing more over it, what comes is its end
		for {
			if _, _, err := v.s.Pair().Recv(context.Background()); err != nil {
				debugf("inbox: the share ended: %v", err)
				w.over(v)
				w.letGo(v)
				close(v.gone)
				return
			}
		}
	}()
	return nil
}

// usedWait bounds the wait for a machine to end a share that used its pass up.
const usedWait = 10 * time.Second

// claimInbox claims code, a share of an inbox, at relay.
func claimInbox(ctx context.Context, e *env, relay, code string) (*inboxVia, error) {
	ctx = withEnv(ctx, e)
	t, err := e.parseTarget(relay, code)
	if err != nil || t.local {
		return nil, cmp.Or(err, anonshare.ErrUsedOrWrong)
	}
	hops, err := resolveHops(ctx, t.number, relay)
	if err != nil {
		return nil, err
	}
	_, _, mb, sid, err := claimAt(ctx, anonshare.NewClaimID(), hops, -1)
	if err != nil {
		return nil, openErr(ctx, relay, err)
	}
	t.sec.SID = sid
	s, target, err := share.Claim(ctx, mb, t.sec, e.nf1Config(relay).Relay)
	if err != nil {
		endMailbox(mb, ctx)
		return nil, err
	}
	return &inboxVia{s: s, mb: mb, target: target, gone: make(chan struct{})}, nil
}

// end tells the machine that this side needs the share no more, and first what
// became of the pass that opened it. After used the machine ends the share, once
// its relay knows: a share that this side ended would be over before that.
func (v *inboxVia) end(used bool, came int64) {
	if used || came > 0 {
		c, cancel := context.WithTimeout(context.Background(), usedWait)
		if came > 0 {
			_ = v.s.Pair().Send(c, recArrived, binary.BigEndian.AppendUint64(nil, uint64(came))) // #nosec G115 -- a count
		}
		if used && v.s.Pair().Send(c, recUsed, nil) == nil {
			select {
			case <-v.gone:
			case <-c.Done():
			}
		}
		cancel()
	}
	closeSession(v.s, anonshare.ReasonDone)
	endMailbox(v.mb, context.Background())
}

// over forgets v: the next session looks for a way again.
func (w *inboxWay) over(v *inboxVia) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.via == v {
		w.via, w.direct = nil, false
	}
}

// letGo ends the sessions of v, a share that ended, if nothing has moved over
// them for a while. They would wait for the machine for 20 s more, and for a
// direct path that did not come before for 5 s: the next session asks at once.
func (w *inboxWay) letGo(v *inboxVia) {
	if w.still == nil || w.still() < shareStill {
		return
	}
	w.mu.Lock()
	open := v.open
	v.open, w.cut = nil, true
	w.mu.Unlock()
	for _, c := range open {
		_ = c.Reset()
	}
}

// close ends the share, once the send has ended.
func (w *inboxWay) close() {
	w.mu.Lock()
	v, used, came := w.via, w.used && w.second, w.came
	if !w.second {
		came = 0
	}
	w.via, w.closed = nil, true
	w.mu.Unlock()
	if v != nil {
		v.end(used, came)
		<-v.gone
	}
}

// ask opens one session beside the send's, over the relay, and ends it: whether
// the machine is there.
func (w *inboxWay) ask(ctx context.Context) error {
	w.mu.Lock()
	v := w.via
	w.mu.Unlock()
	var c nf1Session
	var err error
	if v != nil {
		c, _, err = w.d.dial(ctx, v.target, nfnet.DirectOff, true, nil)
	} else {
		c, err = w.d.message(ctx, w.target, true)
	}
	if err == nil {
		_ = c.Reset()
	}
	return err
}
