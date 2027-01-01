// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"context"
	"crypto/hmac"
	"errors"
	"testing/iotest"
	"time"
)

// The hooks the frozen v1 wire keeps for later versions:
// a PAKE
// extension v1 ignores, records valid over any carrier, a reserved key
// for verification words.

// laterPeer runs a later version's side of the handshake on mb with ad
// as its associated data: the receiver's (PAKE first) or the sender's.
func laterPeer(ctx context.Context, mb Mailbox, sec Secret, ad []byte, receiver bool) error {
	prs, ci := sec.generatorInputs(wireVersion, ThisWire, ThisWire)
	me := newCPace(nil, generator(prs, ci, nil))
	dl := time.Now().Add(time.Minute)
	if receiver {
		if err := mb.Send(ctx, Frame{FramePAKE, pakeMsg(me.Y, ad)}); err != nil {
			return err
		}
	}
	msg, err := expect(ctx, mb, FramePAKE, at(dl), time.Now)
	if err != nil {
		return err
	}
	peer, peerAD, err := parsePAKE(msg)
	if err != nil {
		return err
	}
	ya, ada, yb, adb := me.Y, ad, peer, peerAD
	if !receiver {
		ya, ada, yb, adb = peer, peerAD, me.Y, ad
		if err := mb.Send(ctx, Frame{FramePAKE, pakeMsg(me.Y, ad)}); err != nil {
			return err
		}
	}
	isk, err := me.isk(nil, peer, transcriptIR(ya, ada, yb, adb))
	if err != nil {
		return err
	}
	mk := macKey(isk)
	if !receiver {
		if mac, err := expect(ctx, mb, FrameConfirm, at(dl), time.Now); err != nil || !hmac.Equal(mac, confirmTag(mk, ya, ada)) {
			return errors.Join(errors.New("the v1 receiver's confirmation is wrong"), err)
		}
		return mb.Send(ctx, Frame{FrameConfirm, confirmTag(mk, yb, adb)})
	}
	if err := mb.Send(ctx, Frame{FrameConfirm, confirmTag(mk, ya, ada)}); err != nil {
		return err
	}
	if mac, err := expect(ctx, mb, FrameConfirm, at(dl), time.Now); err != nil || !hmac.Equal(mac, confirmTag(mk, yb, adb)) {
		return errors.Join(errors.New("the v1 sender's confirmation is wrong"), err)
	}
	return nil
}

// at is a deadline that does not move.
func at(t time.Time) func() time.Time { return func() time.Time { return t } }

// streamBox is a byte-transparent carrier other than the relay's mailbox
// (a WebSocket, a TCP stream): frames as WriteFrame encodes them, read
// back with ReadFrame from a reader that hands out one byte at a time
// (any message or segment boundaries). What it would send goes nowhere.
type streamBox struct{ r *bytes.Reader }

func (s streamBox) Send(context.Context, Frame) error { return nil }

func (s streamBox) Recv(context.Context) (Frame, error) {
	return ReadFrame(iotest.OneByteReader(s.r))
}

// adTamper rewrites the associated data of the PAKE frames its party
// sends, as a relay in the path could.
type adTamper struct {
	Mailbox
	edit func(ad []byte) []byte
}

func (m adTamper) Send(ctx context.Context, f Frame) error {
	if f.Kind == FramePAKE {
		f.Body = append(append([]byte(nil), f.Body[:pakeLen]...), m.edit(append([]byte(nil), f.Body[pakeLen:]...))...)
	}
	return m.Mailbox.Send(ctx, f)
}
