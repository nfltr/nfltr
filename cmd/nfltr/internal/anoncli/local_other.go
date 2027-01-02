// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anoncli

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/share/lan"
)

// local opens o on this device's own network, no relay in it: the code is
// the sender's address there and the words. No pass is spent on it.
func (o *Outgoing) local(ctx context.Context) (*Outgoing, error) {
	n := o.e.lan.Load()
	if n == nil { // switched off since the share started
		return nil, lan.ErrNoNetwork
	}
	l, err := lan.Listen(ctx, *n)
	if err != nil {
		return nil, err
	}
	code, link, pw, err := lan.NewCode(l.Number())
	if err != nil {
		_ = l.Mailbox().Close()
		_ = l.Close()
		return nil, err
	}
	if p := o.takePass(); p != nil {
		o.passErr = p.giveBack(nil)
	}
	now := time.Now()
	o.mb, o.ln, o.addr, o.relay, o.Local = l.Mailbox(), l, l.Address(), lan.Host, true
	o.Offer.Direct, o.Offer.Paused = 0, "" // no relay is in it, and no limit
	o.Code, o.Link, o.Expires = code, link, now.Add(anonshare.Unclaimed)
	o.sd = anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: l.SID(), Password: pw, Form: anonshare.FormWords}, now, o.e.recNow)
	return o, nil
}

// claimLocal is Claim of a local share's code.
func (c *Claiming) claimLocal(ctx context.Context, t Target) (*Incoming, error) {
	e := envOf(ctx)
	n := e.lan.Load()
	if n == nil {
		return nil, anonshare.ErrUpdate
	}
	if t.RelayOnly {
		return nil, ErrHidden
	}
	l, err := lan.Dial(ctx, *n, t.number)
	if err != nil {
		return nil, err
	}
	d := &shareDialer{relay: lan.Host}
	d.sessionDialer = sessionDialer{lan: l, path: sync.OnceFunc(func() {
		if on := d.events.Load(); on != nil { // Accept's
			(*on)(nfnet.Event{Kind: "path", Path: "direct", Peer: l.Peer()})
		}
	})}
	t.sec.SID = l.SID()
	in, err := c.paired(ctx, t, l.Mailbox(), &carrier{}, d, "", []string{lan.Host})
	if err != nil {
		d.drop()
		if errors.Is(err, lan.ErrGone) {
			err = ErrSenderGone
		}
		return nil, err
	}
	return in, nil
}
