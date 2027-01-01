// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// A share over what the relay carries for it (MaxShareOf) goes only directly
// (Offer.Direct), and so does every share without a Plus pass while the
// relay's free relay is paused (Offer.Paused). Its nf1 address says so in its signed hints
// (nf1.HintAnonymous), which every released receiver keeps to: no byte of a
// file crosses the relay, a session starts once it is on a direct path, and
// one whose path died ends instead of going back to the relay. The transfer
// then opens others, which wait for a direct path, for receiveOutage; what
// came is kept throughout. The share declares no relayed bytes at its open
// and spends no Plus pass. The relay needs to know nothing of it: it counts
// what it carries, whatever a client declares.

// The relay ends a claimed share an hour after its claim once it wrote less
// than 64 KiB for it in two minutes (relaycore spec/AnonShare.tla QuietDue):
// it takes one that moves on a direct path, which it cannot see, for one that
// stands still. The transfer still needs the share then, to open sessions and
// to find a path again. So from movingAfter on, the receiver of a transfer on
// a direct path says over the box that it moves: a word of movingWord bytes
// every movingEvery, the relay's own measure, twice as often as it asks. It
// counts toward the share's cap as every relayed byte: 4 MB an hour. While
// the free relay is paused the relay takes any word for one that moves, and
// carries little (anonshare.SignalRate): one byte.
const (
	movingAfter = anonshare.Claimed - 10*time.Minute // from the claim
	movingEvery = 30 * time.Second
	movingWord  = 32 << 10
)

// sayMoving says recMoving until ctx ends, while direct holds.
func (in *Incoming) sayMoving(ctx context.Context, direct *atomic.Bool) {
	word := make([]byte, movingWord)
	if in.Offer.Paused != "" {
		word = word[:1]
	}
	next := time.NewTimer(time.Until(in.claimed.Add(movingAfter)))
	defer next.Stop()
	for {
		select {
		case <-next.C:
		case <-ctx.Done():
			return
		}
		next.Reset(movingEvery)
		if (direct.Load() || in.Offer.OnlyDirect()) && !in.pause.quiet() {
			c, cancel := context.WithTimeout(ctx, movingEvery) // a box that takes no word: the next one says it as well
			_ = in.ch.Send(c, recMoving, word)
			cancel()
		}
	}
}

// Offer.Paused.
const (
	pausedNow   = "now"
	pausedMonth = "month"
)

// pausedAs is a relay's reason (anonshare.HTTPMailbox.Paused) as Offer.Paused.
func pausedAs(why error) string {
	switch {
	case why == nil:
		return ""
	case errors.Is(why, anonshare.ErrPausedMonth):
		return pausedMonth
	}
	return pausedNow
}

// PausedWhy is Paused as the relay's reason; nil: the free relay is not paused.
func (o offer) PausedWhy() error {
	switch o.Paused {
	case "":
		return nil
	case pausedMonth:
		return anonshare.ErrPausedMonth
	}
	return anonshare.ErrPaused
}

// OnlyDirect is whether the share goes only directly.
func (o offer) OnlyDirect() bool { return o.Direct > 0 || o.Paused != "" }

// ErrDirectOnly is a share that goes only directly (Bytes, over the Max the
// relay carries, or while its free relay is paused) and has no direct path.
// A receive keeps what it verified.
type ErrDirectOnly struct {
	Bytes, Max int64
	Paused     error // the free relay is paused, and why (it is ErrPaused then)
	Lost       bool  // there was one, and none came again
	Hidden     bool  // this device hides its address, so there can be none
	// NoPass is why the sender, whose person has Plus, had no pass, with which the
	// relay carries it (nil: none was asked for): the reason to say, and not the size.
	NoPass error
}

func (e ErrDirectOnly) Error() string {
	over := pausedLine(e.Paused)
	switch {
	case e.NoPass != nil:
		over = fmt.Sprintf("the relay carries this share (%s) only with a Plus pass, and none was to be had (%v), so it goes only over a direct connection between the two devices", anonshare.Size(anonshare.Over(e.Bytes, MaxShare)), e.NoPass)
	case e.Paused == nil:
		over = overLine(e)
	}
	switch {
	case e.Hidden:
		return over + ", which this device does not allow (relay only)"
	case e.Lost:
		return over + "; that connection was lost and did not come back"
	}
	return over + ", and none could be made"
}

func (e ErrDirectOnly) Unwrap() error { return e.Paused }

func overLine(e ErrDirectOnly) string {
	return fmt.Sprintf("this share is %s, and the relay carries at most %s of one, so it goes only over a direct connection between the two devices", anonshare.Size(anonshare.Over(e.Bytes, e.Max)), anonshare.Size(e.Max))
}

func pausedLine(why error) string {
	until := ""
	if errors.Is(why, anonshare.ErrPausedMonth) {
		until = " until the 1st of next month (UTC)"
	}
	return "free relay transfers are paused" + until + ", so this share goes only over a direct connection between the two devices"
}

// Next is what the two people can do. plus: the largest share a Plus pass
// lets the relay carry (0: not known).
func (e ErrDirectOnly) Next(plus int64) string {
	s := "put both devices on the same Wi-Fi or network (neither side --relay-only)"
	if e.NoPass != nil {
		return s
	}
	if e.Paused != nil {
		if e.Bytes <= max(plus, MaxShare) {
			s += ", or link Plus passes from the phone (Plus, Link a computer)"
		}
		return s
	}
	if e.Bytes <= plus {
		s += ", link Plus passes from the phone (Plus, Link a computer)"
	}
	return s + ", or send it in parts of at most " + anonshare.Size(e.Max)
}

// plusCap is the largest cap of the held relay list's Plus keys.
func plusCap(ctx context.Context) (most int64) {
	for _, k := range envOf(ctx).relays.held().PlusKeys {
		most = max(most, k.Cap)
	}
	return most
}

// directLine is the line before the question, and with the code: "" for a
// share that the relay may carry.
func (o offer) directLine() string {
	switch {
	case o.Paused != "":
		said := pausedLine(o.PausedWhy())
		return strings.ToUpper(said[:1]) + said[1:] + ". The same Wi-Fi or network works best; if none can be made, nothing is sent. A share with Plus goes by the relay too.\n"
	case o.Direct <= 0:
		return ""
	}
	return fmt.Sprintf("This is over the %s the relay carries, so it goes only over a direct connection between the two devices, whatever its size. The same Wi-Fi or network works best; if none can be made, nothing is sent.\n", anonshare.Size(o.Direct))
}

func (o offer) noDirect(lost bool) ErrDirectOnly {
	return ErrDirectOnly{Bytes: o.Bytes, Max: o.Direct, Paused: o.PausedWhy(), Lost: lost}
}

// NoPass is ErrDirectOnly.NoPass of a share that goes only directly.
func (o *Outgoing) NoPass() error { return o.noPass }

// directEnd is the sender's err as ErrDirectOnly when the receiver ended for
// want of a direct path: its word is ReasonPaused, or, from a release before
// such shares, that it failed before any session came.
func (o *Outgoing) directEnd(err error) error {
	if o.Offer.OnlyDirect() && (errors.Is(err, anonshare.ErrPaused) || errors.Is(err, anonshare.ErrPeerFailed) && !o.reached.Load()) {
		no := o.Offer.noDirect(o.reached.Load())
		no.NoPass = o.noPass
		return no
	}
	return err
}

// directEnd is the receive's err as ErrDirectOnly when its last open found
// no direct path; opened: one had before.
func (in *Incoming) directEnd(err error, opened bool) error {
	if in.Offer.OnlyDirect() && (nfnet.CodeOf(err) == nfnet.CodeDirectRequired || errors.Is(err, nf1.ErrDirectRequired)) { // a page has the second: its first session is relayed
		return in.Offer.noDirect(opened)
	}
	return err
}
