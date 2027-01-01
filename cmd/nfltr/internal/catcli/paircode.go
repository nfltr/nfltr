// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
)

// Two computers of one person: one
// shows a one-time code, which is typed at the other. Each has the other in its
// grants then, as it has a phone that lets it send.

// ErrOwnRelay is a code at a machine whose relay is its owner's own: a code
// names a relay of the signed list only.
var ErrOwnRelay = errors.New("a code to type names a relay of the signed list, and this machine uses another")

// appDoor is this machine's address for the next device, once it is served, and
// the door's name: the account's, or with no nfltr up the parked one.
func appDoor(ctx context.Context, s inboxd.Grants) (inboxd.Door, string, error) {
	if inboxDir() == "" {
		return inboxd.Door{}, "", ErrOwnInboxOff
	}
	if appNeed() != "" {
		d, err := parkServed(s, ctx, ownRelay)
		if err != nil {
			err = &AppWhy{inboxd.WhyNot(err.Error()), err}
		}
		return d, inboxd.ParkedDoor, err
	}
	relay, err := linkHost()
	if err != nil {
		return inboxd.Door{}, "", err
	}
	if relay != anoncli.DefaultRelay() {
		return inboxd.Door{}, "", ErrOwnRelay
	}
	d, err := s.Devices(relay)
	return d, inboxd.DevicesDoor, err
}

type enterPair = func(ctx context.Context, device, me string) (bool, error)

// PairCode begins a pairing with another computer: QR is the code to type there,
// Asked its name once somebody typed it, Enter this person's yes.
func PairCode() *AppPairing {
	return pairApp(func(ctx context.Context, g inboxd.Grant, show func(string), enter enterPair) (inboxd.Grant, error) {
		s := grantsBeside(inboxLogPath())
		d, door, err := appDoor(ctx, s)
		if err != nil {
			return g, err
		}
		return showCode(s, ctx, g, machineName(), d, door, show, enter)
	})
}

func showCode(s inboxd.Grants, ctx context.Context, g inboxd.Grant, me string, d inboxd.Door, door string, show func(string), enter enterPair) (inboxd.Grant, error) {
	return pairBy(s, ctx, g, true, me, d, door, func(ctx context.Context, own inboxgrant.Door, key ed25519.PrivateKey, decide decidePair) error {
		o, err := anoncli.OpenPairCode(ctx)
		if err != nil {
			return &AppWhy{whyNoPair(err), err}
		}
		show(o.Code)
		return push.ShowCode(ctx, o.Opened, o.Sender, own, key, decide)
	}, enter)
}

// TypeCode begins a pairing with the computer that shows code: Asked is its
// name, and Enter this person's yes, which returns once that computer's person
// said yes too. QR is not to be called.
func TypeCode(code string) *AppPairing {
	return pairApp(func(ctx context.Context, g inboxd.Grant, _ func(string), enter enterPair) (inboxd.Grant, error) {
		if _, _, err := anonshare.ParseCode(code); err != nil { // before the address is served
			return g, anoncli.ErrNoPairCode
		}
		s := grantsBeside(inboxLogPath())
		d, door, err := appDoor(ctx, s)
		if err != nil {
			return g, err
		}
		return typeCode(s, ctx, g, machineName(), d, door, code, enter)
	})
}

func typeCode(s inboxd.Grants, ctx context.Context, g inboxd.Grant, me string, d inboxd.Door, door, code string, enter enterPair) (inboxd.Grant, error) {
	if len(d.Key) != ed25519.SeedSize {
		return g, errors.New("the key of the address for devices is not one")
	}
	own := ed25519.NewKeyFromSeed(d.Key).Public().(ed25519.PublicKey) //nolint:forcetypeassert // an Ed25519 key's
	_, _, err := anoncli.ReadPairCode(ctx, code, push.Reading{
		Me: func(ctx context.Context, there inboxgrant.Door) (inboxgrant.Device, error) {
			if !there.Device.Equal(there.Key) { // a computer sends with its address's key
				return inboxgrant.Device{}, inboxgrant.ErrRecord
			}
			yes, err := enter(ctx, there.Name, me)
			if err == nil && (!yes || ctx.Err() != nil) {
				err = push.ErrNotPressed
			}
			return inboxgrant.Device{Name: me, Kind: inboxgrant.KindComputer, Key: own, Back: d.Address}, err
		},
		Asked: func(inboxgrant.Door) {},
		// This side keeps it first (send/spec/InboxPair.tla done-early).
		Keep: func(there inboxgrant.Door, t inboxgrant.Terms) (err error) {
			g.Name, g.Kind, g.Device = there.Name, inboxgrant.KindOf(there.Kind), there.Device
			g.Back, g.Door, g.Expires = there.Address, door, min(g.Expires, t.Expires)
			if g, err = s.Make(g, time.Now()); err != nil {
				return err
			}
			return onlyPairing(s, g)
		},
	})
	return g, err
}
