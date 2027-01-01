// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/xfer"
)

// How long a delivery goes on opening sessions while none opens and nothing
// moves.
const (
	// StartWait: before the inbox answered at all.
	StartWait = 40 * time.Second
	// Outage: once it did: this end changes its network, or has none.
	Outage = 2 * time.Minute
	// AwayWait: once it did, and the relay says that nothing serves the
	// address any more: the inbox's machine starts again, or went off.
	AwayWait = time.Minute
)

const beginBound = 30 * time.Second // for the inbox's first words on a session that opened

// Delivery is how one run of a send into an inbox opens its sessions, and
// what it tells while it runs. Every func but Dial may be nil.
type Delivery struct {
	// Dial opens one session to the grant's address, within its own bound.
	Dial func(ctx context.Context) (Conn, error)
	// Sessions is how many run at once (0: AtOnce).
	Sessions int
	// Started runs once, when the inbox took the first session.
	Started func()
	// Progress gets the bytes the inbox holds, Every so often (0: 1 s), and
	// their whole number once it has them. Calls do not overlap.
	Progress func(held int64)
	Every    time.Duration
	// Away is how long it goes on without the inbox, or a network, once it had
	// answered (0: AwayWait and Outage).
	Away time.Duration
	// Gone is how long it goes on while the relay says that nothing serves the
	// address, once the inbox had answered (0: Away, or AwayWait): short for a
	// caller that asks again by itself.
	Gone time.Duration
	// File gets each file's bytes as they are written, by its place in the
	// offer: from several sessions at once.
	File func(index int, n int64)
	// Leave is asked before each chunk, with the bytes that its session has yet
	// to send: true ends that session between two chunks, and Dial opens the
	// next, on a better path. It may wait until over is closed
	// (xfer.Serving.Leave). From several sessions at once.
	Leave func(left int64, over <-chan struct{}) bool
}

// Delivered is what an inbox took.
type Delivered struct {
	Receipt xfer.Receipt
	Files   int
	Bytes   int64
	Sent    int64 // the bytes of files that went for it (0: the inbox had them all)
}

// ErrAway is an inbox that nothing serves now: its machine is off or has no
// network, or the address was removed.
var ErrAway = errors.New("the inbox does not answer: its machine is off or has no network, or the link was removed")

// ErrNoReceipt is an answer of success without the inbox's word on these very
// files (CheckReceipt).
var ErrNoReceipt = errors.New("no receipt of these files")

type receiptError struct{ error }

func (receiptError) Is(t error) bool { return t == ErrNoReceipt }
func (e receiptError) Unwrap() error { return e.error }

// CutError is a delivery that ended with no answer: ctx ended, or no session
// could be opened (Err: why). The same send again goes on where it stopped.
type CutError struct {
	Err error
	// Began: the inbox had taken a session.
	Began bool
	// Landed: every byte had gone, so the files may be there. The same send
	// again gets their receipt then.
	Landed bool
}

func (e *CutError) Error() string { return "the connection to the inbox was lost: " + e.Err.Error() }
func (e *CutError) Unwrap() error { return e.Err }

// Deliver sends src to the inbox of g and returns its receipt. It goes on over
// cuts and changes of network (Outage), and ends with an *xfer.Refusal, the
// inbox's; an error that is ErrAway, ErrNotInbox, ErrNoReceipt or
// xfer.ErrChanged or xfer.ErrUnread; one that opening again would only repeat (Final); or a
// *CutError.
func (g Grant) Deliver(ctx context.Context, src *xfer.Source, d Delivery) (Delivered, error) {
	k := d.Sessions
	if k <= 0 {
		k = AtOnce(src)
	}
	var run [8]byte
	_, _ = rand.Read(run[:])
	t, err := g.Transfer(src.Manifest, run, k)
	if err != nil {
		return Delivered{}, err
	}
	ctx, end := context.WithCancelCause(ctx)
	defer end(nil)
	o := &opener{g: g, t: t, dial: d.Dial, end: end, away: d.Away, gone: d.Gone}
	o.heard()
	first, err := o.open(ctx)
	if err != nil {
		if why := context.Cause(ctx); why != nil {
			err = why
		}
		if errors.Is(err, ErrAway) || Final(err) {
			return Delivered{}, err
		}
		return Delivered{}, &CutError{Err: err}
	}
	if d.Started != nil {
		d.Started()
	}
	every := d.Every
	if every <= 0 {
		every = time.Second
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	var said Said
	var held atomic.Int64
	at := int64(-1)
	tell := func(n int64) {
		if n == at {
			return
		}
		at = n
		o.heard()
		if d.Progress != nil {
			d.Progress(n)
		}
	}
	fin, sent, last := stripe(ctx, src, k, first, func() (Conn, error) { return o.open(ctx) }, func(s Conn, ok bool) {
		if ok {
			_ = s.Close()
		} else {
			_ = s.Reset()
		}
	}, &said, &held, tick.C, func() { tell(held.Load()) }, d.File, d.Leave)
	if fin == nil {
		if why := context.Cause(ctx); why != nil { // the caller's end, or the opener's (its last error)
			last = why
		}
		if last == nil {
			last = errors.New("no session was left")
		}
		landed := said.MayHaveLanded(false)
		if !landed && (errors.Is(last, ErrAway) || Final(last)) {
			return Delivered{}, last
		}
		return Delivered{}, &CutError{Err: last, Began: true, Landed: landed}
	}
	_ = fin.S.Close()
	a := fin.Answer
	switch {
	case fin.Err != nil: // a file changed meanwhile, or cannot be read
		return Delivered{}, fin.Err
	case !a.OK:
		return Delivered{}, &xfer.Refusal{Word: a.Refused, Message: a.Message}
	}
	r, err := CheckReceipt(a, src.Manifest)
	if err != nil {
		return Delivered{}, receiptError{err}
	}
	_, total := src.Files()
	tell(total)
	return Delivered{Receipt: r, Files: a.Files, Bytes: a.Bytes, Sent: sent}, nil
}

// opener opens a delivery's sessions, each again until something else than the
// network says no.
type opener struct {
	g     Grant
	t     Transfer
	dial  func(ctx context.Context) (Conn, error)
	end   context.CancelCauseFunc // the delivery's: no session opens any more
	away  time.Duration           // Delivery.Away
	gone  time.Duration           // Delivery.Gone
	last  atomic.Int64            // when a session opened or a byte landed: UnixNano
	began atomic.Bool             // a session opened
}

func (o *opener) heard() { o.last.Store(time.Now().UnixNano()) }

func (o *opener) open(ctx context.Context) (Conn, error) {
	for try := 1; ; try++ {
		s, err := o.once(ctx)
		if err == nil {
			o.began.Store(true)
			o.heard()
			return s, nil
		}
		if ctx.Err() != nil || Final(err) {
			return nil, err
		}
		wait := StartWait
		if o.began.Load() {
			wait = Outage
		}
		if nfnet.CodeOf(err) == nfnet.CodeNotFound { // the relay's word
			err, wait = fmt.Errorf("%w (%w)", ErrAway, err), AwayWait
			if !o.began.Load() {
				return nil, err
			}
		}
		if o.began.Load() && o.away > 0 {
			wait = o.away
		}
		if o.gone > 0 && errors.Is(err, ErrAway) {
			wait = o.gone
		}
		if time.Since(time.Unix(0, o.last.Load())) >= wait {
			o.end(err)
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(min(try, 5)) * time.Second):
		}
	}
}

// once opens one session up to the engine's frames; ctx's end resets it.
func (o *opener) once(ctx context.Context) (Conn, error) {
	s, err := o.dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	slow := time.AfterFunc(beginBound, func() { _ = s.Reset() })
	err = o.g.Begin(s, o.t)
	slow.Stop()
	if err != nil {
		stop()
		_ = s.Reset()
		return nil, err
	}
	return &ended{Conn: s, stop: stop}, nil
}

// ended is a session whose end lets go of the delivery's ctx.
type ended struct {
	Conn
	stop func() bool
}

func (s *ended) Close() error { defer s.stop(); return s.Conn.Close() }
func (s *ended) Reset() error { defer s.stop(); return s.Conn.Reset() }

// Final is whether opening a session again would only repeat err: something
// answered, and refused.
func Final(err error) bool {
	switch nfnet.CodeOf(err) {
	case nfnet.CodeUsage, nfnet.CodeAuth, nfnet.CodeRefused, nfnet.CodeE2EEPinMismatch, nfnet.CodeBalanceExhausted, nfnet.CodeE2EEClientRefused:
		return true
	}
	return errors.As(err, new(*xfer.Refusal)) || errors.Is(err, ErrNotInbox) || errors.Is(err, inboxgrant.ErrProof) || errors.Is(err, xfer.ErrProtocol) || errors.As(err, new(*tls.CertificateVerificationError))
}
