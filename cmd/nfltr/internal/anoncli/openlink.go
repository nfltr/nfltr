// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

// A receive that starts at an address, not a code: a link to what a machine's
// inbox received (nfltr cp --link, nfltr inbox send; an address of nfltr-send
// send too). It is a share's receive without the
// share: the same sessions, paths, bounds and engine, and no code, box or
// word to the sender but the transfer's own. The page, nfltr receive and the
// apps use it.
//
// OpenLink looks: one session reads the offer and ends, so that nobody holds
// one of the link's sessions while a person decides, and nothing is counted.
// Accept takes: new sessions, each of which has to bring the same offer.

// LinkOptions is a link to open.
type LinkOptions struct {
	Address   capaddr.Address
	RelayOnly bool // no direct path: the machine sees no address of this device
	// Claim is what a link for one device is claimed with (Linked.Once): this
	// device's own, the same at each try, kept before it is returned
	// (xfer.DeviceClaim, xfer.NewClaim). Accept asks for it, for no other link.
	Claim func() (string, error)
}

// Linked is what a link offers.
type Linked struct {
	Offer  Offer
	Landed Landed
	From   string // the machine's name for itself: its own word, "" none
	Once   bool   // for one device: Accept claims it
	// As Incoming's; set before Accept, each may be nil. OnNetwork says
	// ReasonPeerStalled when the machine is the silent one, also when it is
	// off: the receive goes on trying for linkOutage.
	OnPath     PathFunc
	OnNetwork  NetFunc
	OnManifest func(xfer.Manifest)
	OnFile     func(index int, done, size int64)
	OnHeld     func(held int64)
	OnVerified func(index int, file string, from, to int64)

	o LinkOptions
	// behind: OnVerified may be called (the relay list's word)
	behind bool
}

// linkOutage is how long a receive by a link goes on trying while the
// machine, or this device's network, is away (a restart, a network that
// changes). A person who waits longer opens the link again: it goes on from
// what is kept.
const linkOutage = 4 * time.Minute

// ErrLinkNotServed: the relay knows nobody who serves the address now.
// Whether the link is over for long or its machine is off, nobody can say.
var ErrLinkNotServed = errors.New("the machine that serves this link is off or offline now, or the link ended long ago. Try again later: the link stays good until its end, and what arrived is kept")

// ErrLinkRefused is the machine's word that it gives nothing: Word is why, for
// a program (revoked, expired, used_up, claimed, changed, busy, unread; "" another).
type ErrLinkRefused struct{ Word, Message string }

func (e ErrLinkRefused) Error() string { return e.Message }

// ErrLinkWrong: what answers is not the machine the link names, or it does
// not take the link's secret: a character was changed, and nothing of the
// offer was shown.
var ErrLinkWrong = errors.New("this link does not match the machine it leads to: copy it again, whole, from where it was given to you")

// OpenLink reads what the link o offers. It asks the machine for nothing.
func OpenLink(ctx context.Context, o LinkOptions) (*Linked, error) {
	e := envOf(ctx)
	d, err := newShareDialer(e, o.Address.Relay)
	if err != nil {
		return nil, linkErr(err)
	}
	mode := e.nf1Mode(o.RelayOnly)
	if !d.beside() { // a page's direct path takes longer to form than a look
		mode = nfnet.DirectOff
	}
	bound, cancel := context.WithTimeout(ctx, openBound)
	defer cancel()
	c, _, err := d.dial(bound, linkTarget(o.Address), mode, false, nil)
	if err != nil {
		d.drop()
		return nil, linkErr(err)
	}
	stop := context.AfterFunc(bound, func() { _ = c.Reset() })
	m, sum, err := xfer.Look(c)
	stop()
	e.drains.Go(func() { // the reset waits for the machine's word on it, bounded
		_ = c.Reset()
		d.drop()
	})
	if err != nil {
		return nil, linkErr(cmp.Or(bound.Err(), err))
	}
	offer := summarize(m)
	offer.Manifest = sum
	return &Linked{Offer: offer, From: m.From, Once: m.Once, o: o, behind: !e.relays.held().IsOff(relaylist.FeatureCopyBehind)}, nil
}

// ReadLink is the address of a link to download from: the https form or the
// plain address. Its error quotes nothing of s, a secret.
func ReadLink(s string) (capaddr.Address, error) {
	kind, a, err := capaddr.ParseLink(s)
	switch {
	case errors.Is(err, capaddr.ErrNotLink):
		if a, err = capaddr.Parse(strings.TrimSpace(s)); errors.Is(err, capaddr.ErrVersion) {
			return a, capaddr.ErrLinkNewer
		} else if err != nil {
			return a, capaddr.ErrLinkCut
		}
	case err != nil:
		return a, err
	case kind != capaddr.LinkGet:
		return a, ErrLinkPut
	}
	return a, nil
}

// ErrLinkPut is a link of the other kind.
var ErrLinkPut = errors.New("that link is for sending files to a machine, and gives none: open it in a browser, or run nfltr-send send")

func linkTarget(a capaddr.Address) nfnet.Target {
	return nfnet.Target{Kind: nfnet.AddressTarget, Address: a}
}

// linkErr is err, of a session of a link, as a person can use it.
func linkErr(err error) error {
	switch {
	case err == nil, errors.Is(err, context.Canceled):
		return err
	case errors.Is(err, xfer.ErrRefused):
		return ErrLinkRefused{Word: xfer.RefusedWord(err), Message: refusedSaid(xfer.Answer{}, err)}
	}
	switch nfnet.CodeOf(err) {
	case nfnet.CodeNotFound:
		return ErrLinkNotServed
	case nfnet.CodeE2EEPinMismatch, nfnet.CodeE2EEClientRefused, nfnet.CodeUsage:
		return ErrLinkWrong
	}
	return err
}

// Accept receives the offer into dir; received is called with the bytes
// received so far. It succeeds once every file is in dir, each checked, and
// never with a part of the offer: a name that is there already is refused
// (ErrExists) before the machine hears a word. A session that is lost is
// opened again for linkOutage; then, as after any failure that another try
// can outlive, the parts that came are kept in dir (ErrKept) and the same
// link goes on from there. A cancel keeps nothing, but one with ErrStopped
// does.
func (l *Linked) Accept(ctx context.Context, dir string, received func(n int64)) (res Result, err error) {
	name, finishing := taken(dir, l.Offer.Names)
	if name != "" && !finishing {
		return Result{}, ErrExists{name, dir}
	}
	before, err := topNames(dir)
	if err != nil {
		return Result{}, err
	}
	if received == nil {
		received = func(int64) {}
	}
	var kept int64 // verified bytes the stage holds
	started := false
	defer func() {
		switch {
		case err == nil, errors.As(err, new(ErrStoppedSave)): // what is not saved is in the stage, for the next try
		case !started && keptBefore(ctx, err, before, l.Offer.Manifest):
			err = ErrKept{Err: err}
		case kept == 0 || ctx.Err() != nil && !Stopped(ctx) || errors.Is(err, ErrNotOffered) || errors.As(err, new(ErrNoSpace)):
			removeStage(dir, l.Offer.Manifest, before)
		default:
			err = ErrKept{Err: err, Bytes: kept}
		}
	}()
	e := envOf(ctx)
	d, err := newShareDialer(e, l.o.Address.Relay)
	if err != nil {
		return Result{}, linkErr(err)
	}
	d.take()
	d.left.Store(l.Offer.Bytes)
	// The relay's last word: a machine that is off is not this device's network.
	var heard atomic.Int64
	pulse := newPulse(l.OnNetwork, nil, false)
	pulse.Relay(func() time.Time { return time.Unix(0, heard.Load()) })
	defer pulse.Stop()
	defer func() { err = networkDead(ctx, pulse, err) }()

	paths := &linkPaths{on: l.OnPath}
	d.events.Store(new(paths.event))
	mode := e.nf1Mode(l.o.RelayOnly)
	pause := new(pausing) // nobody pauses a link
	ends := &receiveEnd{kept: make(chan struct{})}
	sessions := receiveSessions{end: ends, carried: make(chan struct{}, 1)}
	defer e.drains.Go(func() { sessions.leave(d) })

	var opens share.Opens // a relay over its limit for this address: waited out, never an end
	open := func(ctx context.Context) (xfer.Session, error) {
		if !sessions.begin() {
			return nil, os.ErrClosed
		}
		var c nf1Session
		var onDirect bool
		ended, err := opens.Open(ctx, func(ctx context.Context, extra bool) (err error) {
			bound, cancel := context.WithTimeout(ctx, openBound)
			defer cancel()
			c, onDirect, err = d.dial(bound, linkTarget(l.o.Address), mode, extra, nil)
			return err
		})
		if err != nil {
			sessions.fail()
			code := nfnet.CodeOf(err)
			if code != nfnet.CodeUnreachable && code != nfnet.CodeReset {
				heard.Store(time.Now().UnixNano())
			}
			if errors.Is(err, nf1.ErrTooMany) { // no answer to this session: xfer's outage
				return nil, err
			}
			switch code {
			case nfnet.CodeUsage, nfnet.CodeAuth, nfnet.CodeRefused, nfnet.CodeE2EEPinMismatch, nfnet.CodeBalanceExhausted, nfnet.CodeE2EEClientRefused, nfnet.CodeDirectRequired:
				err = answered{err}
			}
			return nil, err
		}
		heard.Store(time.Now().UnixNano())
		s := &watchedSession{Conn: share.WatchPulse(c, pulse), c: c, direct: onDirect, end: ends, ended: ended, carried: sessions.carried}
		if !sessions.add(s) {
			return nil, os.ErrClosed
		}
		return s, nil
	}

	pulse.Start()
	var mu sync.Mutex
	var held int64
	var allIn atomic.Bool
	room := e.free(dir)
	o := receiving(dir, func(w int64) {
		if w > 0 {
			d.firstLanded()
		}
		mu.Lock()
		defer mu.Unlock()
		kept = held + w
		d.left.Store(l.Offer.Bytes - kept)
		received(kept)
		if kept >= l.Offer.Bytes { // what is left is this side's commit
			allIn.Store(true)
			pulse.Stop()
		}
	}, capRoom(before, room))
	o.Open, o.Outage, o.Sum, o.Claim = open, linkOutage, l.Offer.Manifest, l.o.Claim
	o.Opened = func(s xfer.Session) (k int, spread bool) {
		direct := s.(*watchedSession).direct
		if !direct && l.o.RelayOnly {
			paths.tell("", ReasonRelayOnly)
		}
		return d.sessions(ctx, linkTarget(l.o.Address), direct)
	}
	o.Stages = func(st xfer.Stages) { debugf("receive stages: %v", st) }
	o.End = func(s xfer.Session) error { // committed: the files stay, whatever comes
		_ = senderEnd(s) // the machine read the answer, and counted it
		s.(*watchedSession).leave(e)
		return nil
	}
	o.Committed = func(a *xfer.Answer, names []string) { l.Landed = Landed{names, a.Renamed} }
	o.Manifest, o.File, o.Writing = l.OnManifest, l.OnFile, e.writeHook
	if l.behind {
		o.Verified = l.OnVerified
	}
	run := func(on bool) {
		if on {
			pulse.Start()
		} else {
			pulse.Stop()
		}
	}
	o.Busy = (&busy{p: pulse, run: run, all: &allIn, hook: e.busyHook, say: func() {}}).set
	o.Start = func(_, h int64) {
		d.transferring()
		mu.Lock()
		defer mu.Unlock()
		started = true
		d.left.Store(l.Offer.Bytes - h)
		if held, kept = h, h; h > 0 {
			if l.OnHeld != nil {
				l.OnHeld(h)
			}
			received(kept)
		}
	}
	moves := make(chan func(xfer.Session) bool)
	o.Moves = moves
	mctx, stopMoves := context.WithCancel(ctx)
	var moving sync.WaitGroup
	moving.Go(func() { sessions.leaveTCP(mctx, d, linkTarget(l.o.Address), moves, pause) })
	a, err := xfer.ReceiveFrom(ctx, nil, o)
	stopMoves()
	moving.Wait()
	if ex, ok := errors.AsType[*xfer.ExistsError](err); ok && a.Stopped == nil {
		return Result{}, ErrExists{ex.Name, dir}
	}
	if no := xfer.CannotLand(err); no != nil {
		return Result{}, no
	}
	switch {
	case a.OK:
		return Result{a.Files, a.Bytes}, nil
	case a.Stopped != nil:
		return Result{}, ErrStoppedSave{a.Stopped, dir}
	case ctx.Err() != nil:
		return Result{}, context.Cause(ctx)
	case errors.Is(err, xfer.ErrProtocol) && !started: // the machine serves something else at this address now
		return Result{}, ErrNotOffered
	case err == nil:
		return Result{}, ErrRefused{a.Message}
	}
	if ns := noSpace(err, l.Offer.Bytes, room); ns != nil {
		return Result{}, ns
	}
	if out, ok := errors.AsType[*xfer.OutageError](err); ok && nfnet.CodeOf(out.Err) == nfnet.CodeNotFound {
		return Result{}, ErrLinkNotServed
	}
	if ans, ok := errors.AsType[answered](err); ok {
		err = ans.error
	}
	return Result{}, linkErr(err)
}

// linkPaths says the path's changes of a link's receive.
type linkPaths struct {
	on   PathFunc
	mu   sync.Mutex
	path string // relayed: ""
	why  string
}

func (p *linkPaths) tell(path, why string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if path == p.path && why == p.why {
		return
	}
	p.path, p.why = path, why
	if p.on == nil {
		return
	}
	reason := path
	if path == "" {
		reason = cmp.Or(why, ReasonDirectLost)
	}
	p.on(path != "" && path != ReasonPunched, reason)
}

func (p *linkPaths) event(ev nfnet.Event) {
	switch {
	case ev.Kind != "path":
	case ev.Path == "direct" && ev.Reason == ReasonDirectWebRTC:
		p.tell(ReasonDirectWebRTC, "")
	case ev.Path == agent.PathPunched:
		p.tell(ReasonPunched, "")
	case ev.Path == "direct":
		p.tell(directReason(ev.Peer), "")
	default:
		p.mu.Lock()
		why := cmp.Or(relayedWhy(ev.Reason), p.why)
		p.mu.Unlock()
		p.tell("", why)
	}
}

func refusedSaid(a xfer.Answer, err error) string {
	if a.Message != "" {
		return a.Message
	}
	return strings.TrimPrefix(fmt.Sprint(err), xfer.ErrRefused.Error()+": ")
}
