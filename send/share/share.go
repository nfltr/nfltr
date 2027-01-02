// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package share turns a share code into a one-transfer nf1 address
// (relaycore/spec/ShareAddr.tla): after
// CPace on the share's box (anonshare), the sender mints a capability nf1
// address on its relay, binds the address's routing id to the box (BIND:
// the relay carries its sessions within the box's budget and drops it when
// the box ends), and sends the address sealed under the share's address
// key (ADDRESS). The transfer then runs on the one nf1 path, nfltr-send's
// engine; the box carries signalling only (OnlyNF1).
package share

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/proto/wire/carriage"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// binder is the sender's box carrier: it binds a routing id to the box, ahead
// of what is sent next (anonshare.HTTPMailbox).
type binder interface {
	BindAhead(ctx context.Context, rid [capaddr.RIDSize]byte, proof []byte) error
}

// ErrNoBind is a mailbox that cannot bind (no box carrier under it).
var ErrNoBind = errors.New("share: this mailbox cannot bind an address to its box")

// Offer is the sender's exchange on the opened box mb: it waits for the
// receiver's claim and CPace (sd.Exchange: one guess, ErrWrongGuess,
// ErrBurned), binds l's routing id to the box, and sends l's address
// sealed to the receiver. The session it returns is the box's signalling
// (the end word, CLOSE); the caller serves l and ends the session with the
// transfer's verdict.
func Offer(ctx context.Context, sd *anonshare.Sender, mb anonshare.Mailbox, l *nf1.Listener) (*anonshare.Session, error) {
	b, ok := mb.(binder)
	if !ok {
		return nil, ErrNoBind
	}
	proof := l.RegistrationProof()
	if proof == nil {
		return nil, errors.New("share: the address has no registration proof to bind")
	}
	s, err := sd.Exchange(ctx, mb)
	if err != nil {
		return nil, err
	}
	a := l.Address()
	body, err := addressBody(a)
	if err == nil {
		err = b.BindAhead(ctx, a.RID, proof)
	}
	if err == nil {
		err = s.SendAddress(ctx, body)
	}
	if err != nil {
		_ = s.Close(ctx, anonshare.ReasonFailed)
		return nil, err
	}
	return s, nil
}

// ErrForeignRelay is a sender's address at a host that is not a relay of
// this share: nothing was dialled there.
var ErrForeignRelay = errors.New("the sender's address is at a host that is not this share's relay, so nothing was sent there: ask the sender for a new code, made with their nfltr or Ferryit unchanged")

// Claim is the receiver's exchange on the claimed box mb: CPace with the
// code's secret, then the sealed address. The target is the transfer's nf1
// address; the session is the box's signalling. relays are the hosts this
// share may be carried at, the receiver's own knowledge (host, or host:port
// when not 443): the sender names the address, and one anywhere else would
// have this machine connect to, and show its IP address to, a host the
// sender chose (ErrForeignRelay). A sender sends its address right after the
// pairing: one that does not within anonshare.HandshakeWait, its address lost
// on the way with both sides' connections standing, is ErrNoProgress, and is
// told; a pause does not count (Session.Within).
func Claim(ctx context.Context, mb anonshare.Mailbox, secret anonshare.Secret, relays ...string) (*anonshare.Session, nfnet.Target, error) {
	s, err := anonshare.ReceiveSession(ctx, mb, secret, nil)
	if err != nil {
		return nil, nfnet.Target{}, err
	}
	actx, stop := s.Within(ctx, anonshare.HandshakeWait)
	body, err := s.RecvAddress(actx)
	if err != nil && actx.Err() != nil && ctx.Err() == nil {
		err = ErrNoProgress
	}
	stop()
	var t nfnet.Target
	if err == nil {
		t, err = parseAddressBody(body)
	}
	if err == nil && !slices.ContainsFunc(relays, func(r string) bool { return relayHost(r) == relayHost(t.Address.Relay) }) {
		err = ErrForeignRelay
	}
	if err != nil {
		_ = s.Close(ctx, anonshare.ReasonFailed)
		return nil, nfnet.Target{}, err
	}
	return s, t, nil
}

// relayHost is a relay's host as two names of one compare equal.
func relayHost(s string) string { return strings.ToLower(strings.TrimSuffix(s, ":443")) }

// addressBody is the ADDRESS frame's plaintext: a carriage set holding a's
// text as its critical nf1-address token.
func addressBody(a capaddr.Address) ([]byte, error) {
	text, err := capaddr.Format(a)
	if err != nil {
		return nil, err
	}
	return carriage.Encode([]carriage.Token{{Type: carriage.NF1Address, Bytes: []byte(text)}})
}

// parseAddressBody reads an ADDRESS plaintext: the nf1 address it holds.
func parseAddressBody(b []byte) (nfnet.Target, error) {
	ts, err := carriage.Decode(b, carriage.NF1Address)
	if err != nil {
		return nfnet.Target{}, fmt.Errorf("share: the sender's address: %w", err)
	}
	text := carriage.Find(ts, carriage.NF1Address)
	t, err := nfnet.ParseTarget(string(text))
	if err != nil || t.Kind != nfnet.AddressTarget {
		return nfnet.Target{}, fmt.Errorf("share: the sender sent no nf1 address (%v)", err)
	}
	t.Share = true
	return t, nil
}
