// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The errors, each saying what to do. The cause is behind it (errors.Is,
// errors.As) and in Options.Logger's log.
var (
	// ErrCode is Join's: no session waits under this code.
	ErrCode = errors.New("this code is wrong, already used or older than 10 minutes: ask the other side for a new one")
	// ErrGuess is Offer's session's: a code is good for one attempt.
	ErrGuess = errors.New("someone tried a wrong code, so this one no longer works: offer again and give out the new code")
	// ErrUnused is Offer's session's: nobody joined in 10 minutes.
	ErrUnused = errors.New("nobody joined within 10 minutes: offer again and give out the new code")
	// ErrOver ends a relayed session when the relay's time for it is over: an
	// hour on nfltr.xyz. Ending told of it.
	ErrOver = errors.New("the relay carries a session for a limited time, an hour on nfltr.xyz, and this one's is over: meet again with its pairing, or offer a new code, to go on")
	// ErrPathLost ends a direct session whose path is lost after the relay's
	// time for it was over, with no Pairing to have a new one by.
	ErrPathLost = errors.New("the direct connection is lost, and the relay's time for this session was over before: offer a new code, and call Pairing on the next session, which then goes on through the relay")
	// ErrRemoved ends a session that one side ended with Remove.
	ErrRemoved = errors.New("one side removed the other, which ended this session and their pairing: delete the pairing; to connect again, pair with a new code")
	// ErrBudget is the relay's byte limits, of a session or of this
	// network's day.
	ErrBudget = errors.New("the relay carried all it carries for this session or this network today: try again tomorrow, or run your own relay")
	// ErrFull is the relay's part for apps, taken.
	ErrFull = errors.New("the public relay is full for apps; run your own")
	// ErrBusy is a relay with no room, or with as many sessions or offers of
	// this network as it takes at once or an hour.
	ErrBusy = errors.New("too many sessions at the relay now, or offered or waiting from this network: close one, or try again in a few minutes")
	// ErrStreams is Open's, of a session with as many streams as it holds.
	ErrStreams = errors.New("this side has 1,024 streams open, the most a session holds: close some first")
	// ErrNoDatagrams is SendDatagram's: the session has no direct path now, or
	// the two are not connected yet. It goes on, and datagrams may go later.
	ErrNoDatagrams = errors.New("no datagram goes now: the session is not on a direct path, and through the relay there are only streams: send it on a stream, or leave it out until Datagrams reports true")
	// ErrDatagramSize is SendDatagram's, of more than MaxDatagram bytes.
	ErrDatagramSize = errors.New("a datagram holds at most 1,100 bytes: send less in each, or use a stream")
	// ErrPeerGone ends a session whose other side stopped without a Close.
	ErrPeerGone = errors.New("the connection to the other side is lost (its program ended, or one of the two lost its network): meet again with its pairing, or offer a new code, to go on")
	// ErrAbsent is Meet's: its ctx ended and the other side had not come.
	ErrAbsent = errors.New("the other side did not come: have its app open and waiting too, then meet again; if it removed this pairing, pair again with a new code")
	// ErrPairing is Meet's: these bytes are no Pairing.
	ErrPairing = errors.New("these bytes are no pairing, or a damaged one: pair again with a new code")
	// ErrRelay is a relay that cannot be reached, or carries no sessions.
	ErrRelay = errors.New("no session at this relay: check this machine's network, the relay's name, and that it takes sessions without an account")
	// ErrDirectOnly is a relay that carries nothing now.
	ErrDirectOnly = errors.New("the relay carries no data now, only direct paths: leave RelayOnly off, or run your own relay")
	// ErrUpdate is a relay or another side that this package is too old, or
	// too new, for.
	ErrUpdate = errors.New("the two sides or the relay do not speak the same version: update the app on both sides")
)

// The causes that are this package's own.
var (
	errLost      = errors.New("peer: the connection to the other side ended")
	errDone      = errors.New("peer: the other side closed the session")
	errRemoved   = errors.New("peer: a side removed the other")
	errNoPairing = errors.New("peer: no direct path, no box and no pairing")
	errUnused    = errors.New("peer: no join within the code's life")
)

// failure is one of the errors above and its cause.
type failure struct{ is, cause error }

func (f failure) Error() string   { return f.is.Error() }
func (f failure) Unwrap() []error { return []error{f.is, f.cause} }

// fail is err as this package says it.
func (o Options) fail(ctx context.Context, err error) error {
	if o.Logger != nil {
		o.Logger.Debug("peer: ended", "err", err)
	}
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return err
	}
	if f, ok := err.(failure); ok { // a meeting's for this session's box
		return f
	}
	switch err {
	case errDone:
		return io.EOF
	case net.ErrClosed:
		return err
	}
	if status.Code(err) == codes.ResourceExhausted { // the relay's limits on addresses with no account
		return failure{ErrBusy, err}
	}
	for _, m := range []struct{ from, to error }{
		{anonshare.ErrAppsFull, ErrFull}, // before ErrBusy, which it is too
		{anonshare.ErrUsedOrWrong, ErrCode},
		{anonshare.ErrWrongGuess, ErrGuess},
		{anonshare.ErrBurned, ErrGuess},
		{errUnused, ErrUnused},
		{errRemoved, ErrRemoved},
		{errNoPairing, ErrPathLost},
		{anonshare.ErrExpired, ErrOver},
		{anonshare.ErrBudget, ErrBudget},
		{anonshare.ErrBusy, ErrBusy},
		{nf1.ErrTooMany, ErrBusy},
		{anonshare.ErrPaused, ErrDirectOnly},
		{anonshare.ErrPeerGone, ErrPeerGone},
		{anonshare.ErrPeerLeft, ErrPeerGone},
		{anonshare.ErrIncomplete, ErrPeerGone}, // a CLOSE with no word
		{anonshare.ErrCancelled, ErrPeerGone},
		{errLost, ErrPeerGone},
		{anonshare.ErrUpdate, ErrUpdate},
		{anonshare.ErrPeerUpdate, ErrUpdate},
	} {
		if errors.Is(err, m.from) {
			return failure{m.to, err}
		}
	}
	return failure{ErrRelay, err}
}
