// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pair"
)

// PairWait is how long an inbox waits for its person's Enter once a device
// read the QR.
const PairWait = 2 * time.Minute

// ErrNotPressed is a pairing whose person did not say yes at the inbox.
var ErrNotPressed = errors.New("nobody pressed Enter at the inbox: not paired. For a new QR: nfltr inbox pair, there")

// ErrQRSpent is a QR that somebody read before.
var ErrQRSpent = errors.New("that QR was read before, or is over 10 minutes old. Somebody else may have read it: press nothing at the inbox, stop it there (Ctrl-C), and show a new one: nfltr inbox pair")

// pairError is a pairing's end in the words of a person at either end; what
// ended it (Unwrap) is for programs.
type pairError struct {
	said string
	why  error
}

func (e pairError) Error() string { return e.said }
func (e pairError) Unwrap() error { return e.why }

// notPaired is err of the session under a pairing, which speaks of shares, as
// a person at either end needs it.
func notPaired(err error) error {
	const again = ": not paired. For a new QR, on the inbox's machine: nfltr inbox pair"
	for _, own := range []error{ErrNotPressed, ErrQRSpent, context.Canceled, inboxgrant.ErrRecord, inboxgrant.ErrOtherKey, inboxgrant.ErrNotSeen, anonshare.ErrBudget, anonshare.ErrBusy} {
		if errors.Is(err, own) {
			return err
		}
	}
	switch {
	case errors.Is(err, anonshare.ErrWrongGuess):
		return pairError{"what the device read is not this QR (cut short, or an older one), and a QR works once" + again, err}
	case errors.Is(err, anonshare.ErrExpired):
		return pairError{"nobody read the QR in its 10 minutes" + again, err}
	case errors.Is(err, anonshare.ErrVersion), errors.Is(err, anonshare.ErrFrame), errors.Is(err, anonshare.ErrUpdate), errors.Is(err, anonshare.ErrPeerUpdate):
		return pairError{"one of the two is older than the other and cannot pair with it: update both" + again, err}
	case errors.Is(err, anonshare.ErrCancelled), errors.Is(err, anonshare.ErrPeerLeft), errors.Is(err, anonshare.ErrPeerGone), errors.Is(err, anonshare.ErrDeclined), errors.Is(err, anonshare.ErrIncomplete), errors.Is(err, anonshare.ErrUsedOrWrong):
		return pairError{"the other end stopped" + again, err}
	}
	return fmt.Errorf("the connection between the two did not hold (%w)%s", err, again)
}

// Show has open open a pair session, at the relay whose host the QR then
// names, gives show the QR, and pairs with the device that reads it: decide
// asks the person and stores the grant, whose terms the device is told. Its
// error is the pairing's.
//
// d with a Device pairs both ways with a device that names an inbox of its own
// (Device.Back): that one keeps the pairing first, and Show returns nil once it
// says that it did. Until then decide's caller keeps nothing for good, and no
// session of that device is answered (send/spec/InboxPair.tla Done).
func Show(ctx context.Context, open func(context.Context) (anonshare.Opened, string, error), d inboxgrant.Door, key ed25519.PrivateKey, show func(inboxgrant.QR) error, decide func(context.Context, inboxgrant.Device) (inboxgrant.Terms, error)) error {
	o, host, err := open(ctx)
	if err != nil {
		return err
	}
	if m, ok := o.Mailbox.(interface{ Close() error }); ok {
		defer m.Close() //nolint:errcheck
	}
	q := inboxgrant.QR{Host: host, SID: o.SID, Secret: anonshare.NewSecret(), FP: inboxgrant.Fingerprint(d.Key)}
	if err := show(q); err != nil {
		return err
	}
	return invite(ctx, o, anonshare.NewSender(anonshare.PairSecret(pair.QR(q)), time.Now(), nil), d, key, decide)
}

// ShowCode is Show with a one-time code that a person types at another computer,
// which has no camera: code is a share's code of o, sd its sender's half. No
// fingerprint is compared and none is needed: only who has the code's words can
// have written the records (ProVerif inbox_grant.pv "computer,no-fp").
func ShowCode(ctx context.Context, o anonshare.Opened, sd *anonshare.Sender, d inboxgrant.Door, key ed25519.PrivateKey, decide func(context.Context, inboxgrant.Device) (inboxgrant.Terms, error)) error {
	if m, ok := o.Mailbox.(interface{ Close() error }); ok {
		defer m.Close() //nolint:errcheck
	}
	return invite(ctx, o, sd, d, key, decide)
}

// invite is Show once the other end can begin.
func invite(ctx context.Context, o anonshare.Opened, sd *anonshare.Sender, d inboxgrant.Door, key ed25519.PrivateKey, decide func(context.Context, inboxgrant.Device) (inboxgrant.Terms, error)) error {
	s, err := sd.Exchange(ctx, o.Mailbox)
	if err != nil {
		return notPaired(err)
	}
	reason := anonshare.ReasonFailed
	defer func() { _ = s.Close(context.WithoutCancel(ctx), reason) }()
	first := anonshare.HandshakeWait
	if d.Device != nil { // the other's person is asked before it answers
		first += PairWait
	}
	wait, stop := s.Within(ctx, first)
	defer stop()
	dev, err := inboxgrant.Invite(wait, s.Pair(), o.SID, d, key)
	if err != nil {
		return notPaired(err)
	}
	ask, end := context.WithTimeout(ctx, PairWait)
	defer end()
	left := make(chan error, 1)
	go func() { // it sends nothing now: what ends this is its leaving
		_, _, err := s.Pair().Recv(ask)
		left <- err
		end()
	}()
	terms, err := decide(ask, dev)
	gone := ask.Err() != nil && ctx.Err() == nil
	end()
	if gone = gone && !errors.Is(<-left, context.DeadlineExceeded); gone && err != nil {
		return fmt.Errorf("%q stopped before you pressed Enter: not paired. For a new QR: nfltr inbox pair", dev.Name)
	}
	if err != nil {
		reason = anonshare.ReasonDeclined
		return err
	}
	if d.Device != nil && dev.Back != "" {
		if err := inboxgrant.Accept(ctx, s.Pair(), terms); err != nil {
			return notPaired(err)
		}
		kept, stop := s.Within(ctx, anonshare.HandshakeWait)
		defer stop()
		_, _, err := s.Pair().Recv(kept)
		if errors.Is(err, anonshare.ErrPeerFailed) || !errors.Is(err, anonshare.ErrIncomplete) { // that is its "done"; its "failed" reads as both
			return notPaired(cmp.Or(err, inboxgrant.ErrRecord))
		}
		reason = anonshare.ReasonDone
		return nil
	}
	reason = anonshare.ReasonDone
	return accept(ctx, s, o.Mailbox, terms)
}

// toldWait is how long the relay has to say that it holds the inbox's last word.
const toldWait = 15 * time.Second

// accept tells the device terms and ends s once the relay holds that word: an
// end at once would take back what is still under way. Its error is a device
// that may not know that it is paired; a connection that broke meanwhile is
// one, for a pair session sends no word again.
func accept(ctx context.Context, s *anonshare.Session, mb any, terms inboxgrant.Terms) error {
	var broke <-chan struct{}
	if r, ok := mb.(interface {
		Reconnects() (uint64, <-chan struct{})
	}); ok {
		_, broke = r.Reconnects()
	}
	if err := inboxgrant.Accept(ctx, s.Pair(), terms); err != nil {
		return err
	}
	m, ok := mb.(interface{ CloseSend() error })
	if !ok {
		return nil
	}
	ctx, stop := context.WithTimeout(ctx, toldWait)
	defer stop()
	if err := s.Close(ctx, anonshare.ReasonDone); err != nil {
		// The device can have heard and ended the session first: it says done
		// (read as ErrIncomplete) only once it has the terms.
		if _, _, end := s.Pair().Recv(ctx); errors.Is(end, anonshare.ErrIncomplete) {
			return nil
		}
		return err
	}
	held := make(chan error, 1)
	go func() { held <- m.CloseSend() }() // Show's Close of it ends this
	select {
	case err := <-held:
		select {
		case <-broke:
			return errWordLost
		default:
			return err
		}
	case <-broke:
		return errWordLost
	case <-ctx.Done():
		return ctx.Err()
	}
}

var errWordLost = errors.New("the connection to the relay broke as the device was told")

// Read pairs me with the inbox whose QR is q, through c, its relay's client.
// asked runs when the person is to press Enter there.
func Read(ctx context.Context, c *anonshare.Client, q inboxgrant.QR, me inboxgrant.Device, asked func(inboxgrant.Door)) (inboxgrant.Door, inboxgrant.Terms, error) {
	return Reading{Me: func(context.Context, inboxgrant.Door) (inboxgrant.Device, error) { return me, nil }, Asked: asked}.Read(ctx, c, q)
}

// Reading is what the device does as it pairs.
type Reading struct {
	// Me is the device's word to the inbox, of which nothing was said yet: with
	// Back only when the inbox names a key of its own (Door.Device) and this
	// device's person said yes to it. It has PairWait. Its error ends the
	// pairing as declined, and is Read's.
	Me func(context.Context, inboxgrant.Door) (inboxgrant.Device, error)
	// Asked runs when the person is to say yes at the inbox.
	Asked func(inboxgrant.Door)
	// Keep stores the pairing, before the inbox hears that it was (nil: the
	// caller does, after Read). Its error ends the pairing, and is Read's.
	Keep func(inboxgrant.Door, inboxgrant.Terms) error
}

// Read pairs with the inbox whose QR is q, through c, its relay's client.
func (r Reading) Read(ctx context.Context, c *anonshare.Client, q inboxgrant.QR) (inboxgrant.Door, inboxgrant.Terms, error) {
	fail := func(err error) (inboxgrant.Door, inboxgrant.Terms, error) {
		return inboxgrant.Door{}, inboxgrant.Terms{}, notPaired(err)
	}
	mb, err := c.ClaimSID(ctx, q.SID)
	if errors.Is(err, anonshare.ErrUsedOrWrong) {
		err = ErrQRSpent
	}
	if err != nil {
		return fail(err)
	}
	return r.read(ctx, mb, anonshare.PairSecret(pair.QR(q)), func(ctx context.Context, ch pair.Channel) (inboxgrant.Met, error) {
		return inboxgrant.Meet(ctx, ch, q)
	})
}

// ReadCode is Read of a code that a person typed: mb is the claimed share of
// it, sec its secret (ShowCode).
func (r Reading) ReadCode(ctx context.Context, mb *anonshare.HTTPMailbox, sec anonshare.Secret) (inboxgrant.Door, inboxgrant.Terms, error) {
	return r.read(ctx, mb, sec, func(ctx context.Context, ch pair.Channel) (inboxgrant.Met, error) {
		t, b, err := ch.Recv(ctx)
		if err != nil {
			return inboxgrant.Met{}, err
		}
		var d inboxgrant.Door
		if json.Unmarshal(b, &d) != nil {
			return inboxgrant.Met{}, inboxgrant.ErrRecord
		}
		return inboxgrant.Meet(ctx, &heard{ch, t, b}, inboxgrant.QR{SID: sec.SID, FP: inboxgrant.Fingerprint(d.Key)})
	})
}

// heard is a channel whose first record was read already.
type heard struct {
	pair.Channel
	t pair.RecType
	b []byte
}

func (h *heard) Recv(ctx context.Context) (pair.RecType, []byte, error) {
	if b := h.b; b != nil {
		h.b = nil
		return h.t, b, nil
	}
	return h.Channel.Recv(ctx)
}

// read is Read of a claimed pairing.
func (r Reading) read(ctx context.Context, mb *anonshare.HTTPMailbox, sec anonshare.Secret, meet func(context.Context, pair.Channel) (inboxgrant.Met, error)) (inboxgrant.Door, inboxgrant.Terms, error) {
	fail := func(err error) (inboxgrant.Door, inboxgrant.Terms, error) {
		return inboxgrant.Door{}, inboxgrant.Terms{}, notPaired(err)
	}
	defer mb.Close() //nolint:errcheck
	s, err := anonshare.ReceiveSession(ctx, mb, sec, nil)
	if err != nil {
		return fail(err)
	}
	reason := anonshare.ReasonFailed
	defer func() { _ = s.Close(context.WithoutCancel(ctx), reason) }()
	wait, stop := s.Within(ctx, anonshare.HandshakeWait)
	defer stop()
	met, err := meet(wait, s.Pair())
	if err != nil {
		return fail(err)
	}
	ask, end := context.WithTimeout(ctx, PairWait)
	defer end()
	me, err := r.Me(ask, met.Door)
	if err != nil {
		reason = anonshare.ReasonDeclined
		return inboxgrant.Door{}, inboxgrant.Terms{}, err
	}
	wait, stop = s.Within(ctx, anonshare.HandshakeWait)
	defer stop()
	if err := inboxgrant.Tell(wait, s.Pair(), met, me); err != nil {
		return fail(err)
	}
	r.Asked(met.Door)
	enter, end := context.WithTimeout(ctx, PairWait+10*time.Second)
	defer end()
	t, err := inboxgrant.Paired(enter, s.Pair())
	if err != nil {
		// the inbox closed it, whatever the reason reads as (ErrIncomplete)
		if errors.Is(err, anonshare.ErrDeclined) || errors.Is(err, anonshare.ErrIncomplete) || errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			err = ErrNotPressed
		}
		return fail(err)
	}
	if r.Keep != nil {
		if err := r.Keep(met.Door, t); err != nil {
			return inboxgrant.Door{}, inboxgrant.Terms{}, err
		}
	}
	reason = anonshare.ReasonDone
	return met.Door, t, nil
}
