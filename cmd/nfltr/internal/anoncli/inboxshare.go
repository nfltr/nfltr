// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pair"
	"github.com/nfltr/nfltr/send/share"
)

// InboxShare is a share that a machine's inbox opens for one transfer of a
// paired device that found no direct path to it: an
// ordinary share, within the free limits of this machine's network, whose
// address the inbox serves as it serves its own. The device claims the code;
// nobody types it.
type InboxShare struct {
	Code string

	mb *anonshare.HTTPMailbox
	sd *anonshare.Sender
	l  *nf1.Listener
	ln *nfnet.Listener
	sp *sharePass // the pass it was opened with, if one was
}

// InboxPass is what a share of an inbox may be opened with where the free limits
// refuse it (relaycore/spec/PlusLend.tla Open). None of it: a free share only.
type InboxPass struct {
	Lent []byte // the device's own, for this transfer; it stays the device's
	Own  bool   // with none lent: this machine's (WithPasses), for its own person's device
	For  string // the transfer
}

// lentPass is the Passes of a pass that was lent: it is not this machine's to
// keep, so what becomes of it is not written down here.
type lentPass struct{}

func (lentPass) Take(context.Context, string) (*HeldPass, error) { return nil, nil }
func (lentPass) Retake(string) *HeldPass                         { return nil }
func (lentPass) Return(*HeldPass) error                          { return nil }
func (lentPass) Drop(*HeldPass)                                  {}

func (p InboxPass) share(ctx context.Context) *sharePass {
	switch {
	case len(p.Lent) > 0:
		return &sharePass{from: lentPass{}, held: &HeldPass{Pass: p.Lent}}
	case p.Own:
		sp := newSharePass(ctx)
		sp.transfer = p.For
		return sp
	}
	return &sharePass{}
}

// ListenInbox serves l, the address of a machine's inbox with no account behind
// it, at its relay for as long as the machine runs (nfnet.ListenOptions.Parked).
// events: what becomes of its connection there (nil: nobody asks).
func ListenInbox(ctx context.Context, l *nf1.Listener, events func(nfnet.Event)) (*nfnet.Listener, error) {
	e := envOf(ctx)
	cfg := e.nf1Config(l.Address().Relay)
	var id [4]byte
	_, _ = rand.Read(id[:])
	cfg.Agent, cfg.Events = "inbox-"+hex.EncodeToString(id[:]), events
	ctx = e.withDevice(ctx)
	if e.nf1Agent != nil {
		ctx = e.nf1Agent(ctx)
	}
	return nfnet.Listen(ctx, cfg, "inbox", nfnet.ListenOptions{Address: l, Direct: nfnet.DirectOn, Parked: true})
}

// InboxRelay picks a share relay for the address of an inbox with no account,
// none of tried; false: there is no other.
func InboxRelay(ctx context.Context, tried map[string]bool) (string, bool) {
	r, ok := pickRelay(ctx, tried, "", "")
	return r.Host(), ok && !tried[r.Host()]
}

// inboxClaimWait is how long the device has to claim the code: it waits for it.
const inboxClaimWait = 2 * time.Minute

// OpenInboxShare opens one at relay for left bytes. ErrSharesSpent: relay takes
// no more from this network today, or not so much in one share. pass: what it is
// opened with where those limits refuse it.
func OpenInboxShare(ctx context.Context, relay string, left int64, pass InboxPass) (*InboxShare, error) {
	at, sp := namedAt(ctx, relay), pass.share(ctx)
	op, err := openShareAt(ctx, relay, at, left, sp, true)
	if err != nil {
		_ = sp.giveBack(err)
		return nil, Spent(openErr(ctx, relay, err))
	}
	o := &InboxShare{mb: op.Mailbox.(*anonshare.HTTPMailbox), sp: sp}
	if op.Signal { // the relay carries no file now, and a direct path did not come
		o.drop(ctx)
		return nil, ErrSharesSpent{op.Paused, true}
	}
	if o.l, o.ln, err = listenShare(ctx, relay, false, false, &agent.PathLog{}); err != nil {
		o.drop(ctx)
		return nil, Spent(err)
	}
	number, err := codeNumber(at, op.Channel)
	if err == nil {
		var pw []byte
		if o.Code, pw, err = anonshare.NewCode(number); err == nil {
			o.sd = anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: op.SID, Password: pw, Form: anonshare.FormWords}, time.Now(), envOf(ctx).recNow)
			return o, nil
		}
	}
	o.drop(ctx)
	return nil, err
}

// ErrSharesSpent is a share that the relay's free limits do not allow today.
// Day: for the network's limit of the day, or a relay that carries no free share
// now; else for the most of one share.
type ErrSharesSpent struct {
	Err error
	Day bool
}

// ErrSharesBusy is one that they do not allow now, and do within the hour: this
// network opened too many shares, or has too many open.
type ErrSharesBusy struct{ Err error }

func (e ErrSharesBusy) Error() string { return e.Err.Error() }
func (e ErrSharesBusy) Unwrap() error { return e.Err }

// busyBudgets begin relay-core's refusals of that kind (anonshare Limits.rateErr,
// waitingErr, openedErr; TestSharesBusy fails when they change).
var busyBudgets = []string{"this network started ", "this network has too many "}

func (e ErrSharesSpent) Error() string { return e.Err.Error() }
func (e ErrSharesSpent) Unwrap() error { return e.Err }

// isBudget is whether err is relay-core's budget refusal that begins so.
func isBudget(err error, begins ...string) bool {
	said := strings.TrimPrefix(err.Error(), anonshare.ErrBudget.Error()+": ")
	return errors.Is(err, anonshare.ErrBudget) && slices.ContainsFunc(begins, func(b string) bool { return strings.HasPrefix(said, b) })
}

// Spent is err, ErrSharesBusy or ErrSharesSpent where the relay's free limits
// are why.
func Spent(err error) error {
	switch {
	case isBudget(err, busyBudgets...):
		return ErrSharesBusy{err}
	case errors.Is(err, anonshare.ErrBudget), errors.Is(err, anonshare.ErrPaused):
		return ErrSharesSpent{err, errors.Is(err, anonshare.ErrPaused) || isBudget(err, dayBudget)}
	}
	return err // the share's address refused too: its class has a place again once another share ends
}

// drop ends a share that nobody claimed.
func (o *InboxShare) drop(ctx context.Context) {
	defer o.sp.giveBack(nil) //nolint:errcheck // not written, it is held until this process ends
	cancelOn(envOf(ctx), o.mb, func(c context.Context) error {
		return o.mb.Send(c, anonshare.Frame{Kind: anonshare.FrameClose, Body: []byte(anonshare.ReasonCancelled)})
	})
	if o.ln != nil {
		_ = o.ln.Close()
	}
}

// Run serves each session at the share's address, address, until the device
// ended the share, the relay did, or ctx ended; nobody claimed it in time is
// an error, and ErrSharesSpent a share that carried its most. claimed is called
// once the code is used. It returns once each serve has.
func (o *InboxShare) Run(ctx context.Context, claimed func(), serve func(c net.Conn, address capaddr.Address)) error {
	cctx, stop := context.WithTimeout(ctx, inboxClaimWait)
	defer stop()
	s, err := share.Offer(cctx, o.sd, o.mb, o.l)
	if err != nil {
		o.drop(ctx)
		return Spent(err)
	}
	claimed()
	var open sync.WaitGroup
	defer open.Wait()
	defer o.ln.Close() //nolint:errcheck
	open.Go(func() {
		for {
			c, err := o.ln.Accept()
			if err != nil {
				return
			}
			open.Go(func() { serve(c, o.l.Address()) })
		}
	})
	used := false
	for err == nil { // the device says only what became of the pass, as it ends the share
		var what pair.RecType
		var b []byte
		what, b, err = s.Pair().Recv(ctx)
		switch h := o.sp.held; {
		case err != nil || h == nil:
		case what == recArrived && len(b) == 8:
			h.Arrived += int64(min(binary.BigEndian.Uint64(b), 1<<50)) // #nosec G115 -- bounded
		case what == recUsed && !used:
			used = true // the relay is told before the share ends (PlusLend.tla Finish)
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), reportWait)
			_ = o.mb.Report(c, anonshare.Report{Platform: platform, Path: "relay", Reason: ReasonNoRoute, Used: true})
			cancel()
			closeSession(s, anonshare.ReasonDone)
		}
	}
	if used {
		o.sp.from.Drop(o.sp.held)
	} else {
		_ = o.sp.giveBack(nil)
	}
	if ctx.Err() != nil {
		cancelOn(envOf(ctx), o.mb, func(c context.Context) error { return s.Close(c, anonshare.ReasonCancelled) })
		return ctx.Err()
	}
	endMailbox(o.mb, ctx)
	if errors.Is(err, anonshare.ErrIncomplete) { // the device needs it no more: its sessions say what arrived
		return nil
	}
	return Spent(err)
}
