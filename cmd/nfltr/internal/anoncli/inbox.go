// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

// Sending into an inbox from an app or, by a link,
// from the browser page. The pairing
// and the send are send/push's, which nfltr-send runs too. What is here is the
// app's side of its network: how it trusts relays, its own addresses and
// changes of network, and what it says of the path and of a stall.

// PairInbox pairs with the inbox whose QR is q (push.Reading). A relay that could not be reached is
// ErrUnreachable while nothing of the QR is spent, else ErrConnLost.
func PairInbox(ctx context.Context, q inboxgrant.QR, r push.Reading) (inboxgrant.Door, inboxgrant.Terms, error) {
	w, joined := &carrier{}, false
	c := w.client(ctx, q.Host, envOf(ctx).dial())
	asked := r.Asked
	r.Asked = func(d inboxgrant.Door) { joined = true; asked(d) }
	d, t, err := r.Read(ctx, c, q)
	switch {
	case err == nil || ctx.Err() != nil:
		return d, t, err
	case netErr(err) && !joined:
		err = ErrUnreachable{q.Host, err}
	case netErr(err):
		err = ErrConnLost{err}
	}
	return d, t, err
}

// InboxSend is a send into an inbox (one use): push's delivery on the app's
// network. Its funcs may be nil and are set before Run.
type InboxSend struct {
	Grant     push.Grant
	RelayOnly bool          // no direct path: no address of this device is sent
	Gone      time.Duration // push.Delivery's
	OnStart   func()
	OnPath    PathFunc
	OnNetwork NetFunc
	OnBytes   func(held int64)
	OnFile    func(index int, n int64)
	// OnName is told, after a send that arrived and maybe once Run returned,
	// the machine's name for itself: its word on a session to Grant's address,
	// which only that address's key opens.
	OnName func(name string)

	paths agent.PathLog
	left  atomic.Int64 // bytes the inbox does not have yet: the path choice skips a send about to end
	heard atomic.Int64 // when the relay last answered (UnixNano)
	moved atomic.Int64 // when a byte last landed (UnixNano)
	mu    sync.Mutex   // path, why
	path  string
	why   string
}

// inboxBytes is how often the bytes the inbox holds are told.
const inboxBytes = 200 * time.Millisecond

// pageBytes is inboxBytes for a page, whose next bytes may wait for the ones
// that landed (pageDialer.leave).
const pageBytes = 20 * time.Millisecond

// PathFacts is what the send saw of its paths so far, without an address.
func (o *InboxSend) PathFacts() agent.PathFacts { return o.paths.Facts() }

// RelayHeard is whether the relay answered this send within push.StartWait.
func (o *InboxSend) RelayHeard() bool {
	return time.Since(time.Unix(0, o.heard.Load())) < push.StartWait+openBound
}

// Run sends src once (push.Grant.Deliver).
func (o *InboxSend) Run(ctx context.Context, src *xfer.Source) (push.Delivered, error) {
	e := envOf(ctx)
	_, total := src.Files()
	o.left.Store(total)
	cfg := e.nf1Config(o.Grant.Address.Relay)
	cfg.PathLog, cfg.Remaining, cfg.Events = &o.paths, o.left.Load, o.event
	d, err := newSessionDialer(e, cfg)
	if err != nil {
		return push.Delivered{}, err
	}
	var last func() // what is left to do on d
	defer func() {
		e.drains.Go(func() {
			if last != nil {
				last()
			}
			_ = d.Close() // its direct connections drain
		})
	}()
	d.sending()
	target, mode := nfnet.Target{Kind: nfnet.AddressTarget, Address: o.Grant.Address}, e.nf1Mode(o.RelayOnly)
	t, err := o.Grant.Transfer(src.Manifest, [8]byte{}, 1)
	if err != nil {
		return push.Delivered{}, err
	}
	pass := &sharePass{}
	if o.Grant.Device != nil { // a pass is lent to a paired device, never to whoever made a link
		pass = newSharePass(ctx)
		pass.transfer = "inbox/" + hex.EncodeToString(t.ID[:])
	}
	files := newRelayedFiles(src.Manifest.Entries)
	way := &inboxWay{e: e, d: d, grant: o.Grant, id: t.ID, left: o.left.Load, target: target, mode: mode, one: make(chan struct{}, 1),
		pass: pass, most: MaxShareOf(ctx), asks: make(chan struct{}, 1),
		still: func() time.Duration { return time.Since(time.Unix(0, o.moved.Load())) }}
	defer func() { e.drains.Go(way.close) }()
	pulse := newPulse(o.OnNetwork, nil, false)
	pulse.Relay(func() time.Time { return time.Unix(0, o.heard.Load()) })
	defer pulse.Stop()
	var opens share.Opens // a relay over its limit for this address: waited out, never an end
	dial := func(ctx context.Context) (push.Conn, error) {
		var c nf1Session
		ended, err := opens.Open(ctx, func(ctx context.Context, extra bool) (err error) {
			bound, cancel := context.WithTimeout(ctx, openBound)
			defer cancel()
			c, err = way.open(o.hears(bound), extra)
			return err
		})
		if c := nfnet.CodeOf(err); err == nil || c != nfnet.CodeUnreachable && c != nfnet.CodeReset && !errors.Is(err, context.DeadlineExceeded) {
			o.now(&o.heard) // the relay's answer; a page's dial has no trace to say so
		}
		if err != nil {
			return nil, err
		}
		return &inboxSession{Conn: share.NotePulse(c, pulse), c: c, ended: ended}, nil
	}
	actx, stop := context.WithCancel(ctx)
	defer stop()
	page, sessions, away, every := !d.beside(), 0, time.Duration(0), inboxBytes
	if page { // it waits for the machine as its receive by a link does
		sessions, _ = d.sessions(ctx, target, false)
		away, every = linkOutage, pageBytes
	}
	got, err := o.Grant.Deliver(ctx, src, push.Delivery{Dial: dial, Sessions: sessions, Away: away, Gone: o.Gone, Every: every, Leave: d.leave,
		File: func(i int, n int64) {
			files.wrote(i, n, !o.direct())
			if o.OnFile != nil {
				o.OnFile(i, n)
			}
		},
		Started: func() {
			o.now(&o.moved)
			debugf("inbox: it answered")
			pulse.Start()
			if d.transferring(); o.OnStart != nil {
				o.OnStart()
			}
			if page { // it opens no session beside the send's to ask with
				return
			}
			e.drains.Go(func() { // an ask that no relay answers ends up to 15 s after the send
				pulse.Ask(actx, func() bool { return !o.direct() && way.answers() }, func(ctx context.Context, reached, alive func()) error {
					return way.ask(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { o.now(&o.heard); reached() }, GotFirstResponseByte: alive}))
				})
			})
			e.drains.Go(func() {
				o.listen(actx, func() bool { return !way.answers() }, func(ctx context.Context) {
					if way.ask(ctx) == nil { // it is there, at work on what it has
						pulse.Note()
					}
				})
			})
		},
		Progress: func(held int64) {
			o.now(&o.moved)
			files.holds(held)
			if held > 0 {
				d.firstLanded()
			}
			d.holds(held)
			if o.left.Store(total - held); page && held >= total {
				pulse.Stop() // what is left is the inbox's commit, whose silence is no stall
			}
			if o.OnBytes != nil {
				o.OnBytes(held)
			}
		}})
	way.settle(err == nil, o.direct(), got.Sent > 0, files.arrived())
	if err == nil && o.OnName != nil && way.account() { // with no account behind it, the relay carries little for the address
		last = func() { o.name(context.WithoutCancel(ctx), d, target) }
	}
	return got, err
}

// name asks the machine at target for its name (push.Grant.Look). One that
// does not say, an older one say, keeps the name it has.
func (o *InboxSend) name(ctx context.Context, d sessionDialer, target nfnet.Target) {
	ctx, cancel := context.WithTimeout(ctx, openBound)
	defer cancel()
	c, err := d.message(ctx, target, true)
	if err != nil {
		return
	}
	defer c.Close() //nolint:errcheck
	defer context.AfterFunc(ctx, func() { _ = c.Reset() })()
	if about, err := o.Grant.Look(c); err == nil {
		o.OnName(about.From)
	}
}

func (o *InboxSend) now(at *atomic.Int64) { at.Store(time.Now().UnixNano()) }

// hears is ctx whose dial notes when the relay took its connection.
func (o *InboxSend) hears(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { o.now(&o.heard) }})
}

// listenEvery is how often a direct send that stands still asks the relay for
// a sign, so that a stall is told as whose it is: its bytes do not pass the
// relay, which is otherwise not heard.
const listenEvery = 5 * time.Second

// listenSeldom is the same for an address with no account, for which the relay
// carries little: a few minutes of the first would use it up. It is below
// share.StallAfter, or a machine at work is told as one that stopped.
const listenSeldom = 2 * listenEvery

func (o *InboxSend) listen(ctx context.Context, seldom func() bool, ask func(context.Context)) {
	t := time.NewTicker(listenEvery)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !o.direct() || time.Since(time.Unix(0, o.moved.Load())) < listenEvery {
			continue
		}
		if seldom() && time.Since(last) < listenSeldom {
			continue
		}
		last = time.Now()
		bound, cancel := context.WithTimeout(ctx, listenEvery)
		ask(o.hears(bound))
		cancel()
	}
}

func (o *InboxSend) direct() bool { o.mu.Lock(); defer o.mu.Unlock(); return o.path != "" }

// event is the dialer's word on the path, told as a share's receiver tells it
// (Incoming.Accept).
func (o *InboxSend) event(ev nfnet.Event) {
	if ev.Kind != "path" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	path, why := "", ""
	switch {
	case ev.Path == agent.PathPunched:
		path = ReasonPunched
	case ev.Path == agent.PathDirect && ev.Reason == ReasonDirectWebRTC: // a page's: its browser tells no address
		path = ReasonDirectWebRTC
	case ev.Path == agent.PathDirect:
		path = directReason(ev.Peer)
	default:
		why = cmp.Or(relayedWhy(ev.Reason), o.why) // a renewed relayed stream keeps the reason
		if o.path != "" {
			why = cmp.Or(why, ReasonDirectLost)
		}
	}
	if path == o.path && why == o.why {
		return
	}
	o.path, o.why = path, why
	debugf("inbox: path %q (%s)", path, why)
	if o.OnPath != nil {
		o.OnPath(path != "" && path != ReasonPunched, cmp.Or(path, why))
	}
}

// inboxSession is one session of the send, whose bytes its pulse hears.
type inboxSession struct {
	net.Conn
	c     nf1Session
	ended func()
}

func (s *inboxSession) Close() error { defer s.ended(); return s.c.Close() }
func (s *inboxSession) Reset() error { defer s.ended(); return s.c.Reset() }

// AskInbox is what the inbox at a says of the link that names it: whose it is,
// and what it takes (push.Grant.Look). It offers nothing. push.ErrNoLook is an
// inbox from before the look, which may take files all the same.
func AskInbox(ctx context.Context, a capaddr.Address) (push.About, error) {
	return LookInbox(ctx, push.Grant{Address: a})
}

// LookInbox is AskInbox of the inbox of g, a pairing's.
func LookInbox(ctx context.Context, g push.Grant) (about push.About, err error) {
	err = askInbox(ctx, g, func(rw io.ReadWriter) (err error) { about, err = g.Look(rw); return err })
	return about, err
}

// GiveBack gives the machine of g the address that it can send to me at
// (push.Grant.GiveBack).
func GiveBack(ctx context.Context, g push.Grant, me inboxgrant.Device) error {
	return askInbox(ctx, g, func(rw io.ReadWriter) error { return g.GiveBack(rw, me) })
}

// askInbox runs ask on a session of its own to the inbox of g.
func askInbox(ctx context.Context, g push.Grant, ask func(io.ReadWriter) error) error {
	e := envOf(ctx)
	d, err := newSessionDialer(e, e.nf1Config(g.Address.Relay))
	if err != nil {
		return err
	}
	bound, cancel := context.WithTimeout(ctx, openBound)
	defer cancel()
	c, err := d.message(bound, linkTarget(g.Address), false) // a direct path takes longer to form than a look
	if err != nil {
		_ = d.Close()
		return err
	}
	stop := context.AfterFunc(bound, func() { _ = c.Reset() })
	err = ask(c)
	stop()
	e.drains.Go(func() {
		_ = c.Close()
		_ = d.Close()
	})
	if err != nil {
		return cmp.Or(bound.Err(), err)
	}
	return nil
}

// AwayGone is InboxSend.Gone of a send to a phone: how long it goes on once the
// relay says that the phone is gone, before its person is asked to open Ferryit.
const AwayGone = 10 * time.Second

// How often a phone whose Ferryit is not open is asked again.
var awayAgain = []time.Duration{3 * time.Second, 6 * time.Second, 12 * time.Second, 15 * time.Second}

// AwayWait is a send's wait for a phone whose Ferryit is not open.
type AwayWait struct {
	Waiting func()          // Ferryit is not open there: ask its person to open it (nil: nobody hears)
	Here    <-chan struct{} // the phone was heard of: ask it now (nil: it never is)
	Anew    bool            // something else was said since: Waiting is called again
	n       int
}

// Again is whether a run that failed with err is followed by another, and
// returns when it is time. heard is InboxSend.RelayHeard. Nothing but the phone
// being away begins a wait; once it waits, this device's own lost network is
// waited out too.
func (w *AwayWait) Again(ctx context.Context, err error, heard bool) bool {
	if !w.Away(ctx, err, heard) {
		return false
	}
	if (w.n == 0 || w.Anew) && w.Waiting != nil {
		w.Waiting()
	}
	w.Anew = false
	select {
	case <-ctx.Done():
	case <-w.Here:
	case <-time.After(awayAgain[min(w.n, len(awayAgain)-1)]):
	}
	w.n++
	return true
}

// Away is whether a run that failed with err is one that Again waits after.
func (w *AwayWait) Away(ctx context.Context, err error, heard bool) bool {
	cut, isCut := errors.AsType[*push.CutError](err)
	if isCut && cut.Began {
		w.n = 0 // it had answered
	}
	away := errors.Is(err, push.ErrAway)
	switch _, refused := errors.AsType[*xfer.Refusal](err); {
	case refused, !isCut && !away, ctx.Err() != nil && !(isCut && cut.Landed):
		return false
	case w.n == 0 && !away && (cut.Landed || cut.Began || !heard):
		return false
	}
	return true
}
