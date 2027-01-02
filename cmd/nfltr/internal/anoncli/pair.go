// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
)

// OpenPair opens a pairing's session (anonshare.KindPair) at a relay of the
// signed list, as a share is opened, and returns that relay's host: one that
// does not answer or has no room is passed over.
func OpenPair(ctx context.Context) (anonshare.Opened, string, error) {
	if pin := os.Getenv(relaytrust.PinEnv); pin != "" { // a phone has none, and its app pinned the relay
		if err := PinRelay(pin); err != nil {
			return anonshare.Opened{}, "", err
		}
	}
	failed := map[string]bool{}
	var tried []string
	var err error
	for {
		r, ok := pickRelay(ctx, failed, "", "")
		if !ok {
			return anonshare.Opened{}, "", ErrNoRelay{tried, err}
		}
		var op anonshare.Opened
		if op, err = OpenPairAt(ctx, relayClient(ctx, r.Host()), r.Host()); err == nil {
			return op, r.Host(), nil
		}
		if !elsewhere(err) {
			return op, "", err
		}
		failed[r.Host()], tried = true, append(tried, r.Host())
	}
}

// OpenPairAt opens one at host, whose client is c.
func OpenPairAt(ctx context.Context, c *anonshare.Client, host string) (anonshare.Opened, error) {
	octx, cancel := context.WithTimeout(ctx, openWaitDefault)
	defer cancel()
	op, err := c.Open(octx, anonshare.KindPair, 0)
	if err != nil {
		return op, openErr(ctx, host, err)
	}
	return op, nil
}

// PairCode is a pairing that begins with a one-time code, for a computer that
// has no camera to read a QR (push.ShowCode).
type PairCode struct {
	Code string // to type at the other computer; it works once
	anonshare.Opened
	Sender *anonshare.Sender
}

// OpenPairCode opens one at a listed relay, which the code names.
func OpenPairCode(ctx context.Context) (PairCode, error) {
	failed := map[string]bool{}
	var tried []string
	var err error
	for {
		r, ok := pickRelay(ctx, failed, "", "")
		if !ok {
			return PairCode{}, ErrNoRelay{tried, err}
		}
		at := listedAt(ctx, r.ID)
		var op anonshare.Opened
		if op, err = openListed(ctx, r.Host(), at, 1, &sharePass{}); err == nil {
			return pairCode(ctx, op, at)
		}
		err = openErr(ctx, r.Host(), err)
		if !elsewhere(err) {
			return PairCode{}, err
		}
		failed[r.Host()], tried = true, append(tried, r.Host())
	}
}

func pairCode(ctx context.Context, op anonshare.Opened, at anonshare.At) (PairCode, error) {
	number, err := codeNumber(at, op.Channel)
	if err == nil {
		var pw []byte
		var code string
		if code, pw, err = anonshare.NewCode(number); err == nil {
			sec := anonshare.Secret{Kind: anonshare.KindShare, SID: op.SID, Password: pw, Form: anonshare.FormWords}
			return PairCode{code, op, anonshare.NewSender(sec, time.Now(), envOf(ctx).recNow)}, nil
		}
	}
	if mb, ok := op.Mailbox.(*anonshare.HTTPMailbox); ok {
		endMailbox(mb, ctx)
	}
	return PairCode{}, err
}

// ErrNoPairCode is a text that is no code to pair with.
var ErrNoPairCode = errors.New("that is no code to pair with")

// ReadPairCode pairs with the computer that shows code (push.Reading). Its
// errors are PairInbox's, ErrNoPairCode before anything was asked, and
// push.ErrQRSpent for a code that is wrong, used or old.
func ReadPairCode(ctx context.Context, code string, r push.Reading) (inboxgrant.Door, inboxgrant.Terms, error) {
	fail := func(err error) (inboxgrant.Door, inboxgrant.Terms, error) {
		return inboxgrant.Door{}, inboxgrant.Terms{}, err
	}
	number, pw, err := anonshare.ParseCode(code)
	if err != nil {
		return fail(ErrNoPairCode)
	}
	hops, err := resolveHops(ctx, number, "")
	if err != nil {
		return fail(ErrNoPairCode)
	}
	_, host, mb, sid, err := claimAt(ctx, anonshare.NewClaimID(), hops, -1)
	switch {
	case errors.Is(err, anonshare.ErrUsedOrWrong):
		return fail(push.ErrQRSpent)
	case err != nil && netErr(err) && ctx.Err() == nil:
		return fail(ErrUnreachable{host, err})
	case err != nil:
		return fail(err)
	}
	d, t, err := r.ReadCode(ctx, mb, anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: pw, Form: anonshare.FormWords})
	if err != nil && netErr(err) && ctx.Err() == nil {
		err = ErrConnLost{err}
	}
	return d, t, err
}
