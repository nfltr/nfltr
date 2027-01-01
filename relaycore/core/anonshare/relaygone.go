// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import "errors"

// ErrRelayGone is the share's relay gone mid-share (relays are ephemeral:
// one may vanish at any time, and stores nothing): the carrier broke and
// did not come back for Abandon, or came back to a relay that no longer
// knows the share, or no ack moved while the carrier stayed broken. The
// share ended; nothing moves it to another relay: send it again.
var ErrRelayGone = errors.New("share ended: the relay went away; send again")

// relayGone is ErrRelayGone (its text, errors.Is) with its cause.
type relayGone struct{ cause error }

func (e relayGone) Error() string        { return ErrRelayGone.Error() }
func (e relayGone) Is(target error) bool { return target == ErrRelayGone }
func (e relayGone) Unwrap() error        { return e.cause }
