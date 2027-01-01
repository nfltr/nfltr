// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anoncli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

// BufferWay is a device's way to the computer that keeps files for a phone:
// the phone's, or that of a sender which has the
// phone's word. As a send into that inbox, it is a direct path, or a share.
type BufferWay struct {
	e     *env
	d     sessionDialer
	way   *inboxWay
	left  int64
	opens share.Opens
}

// LeavePass is the one Plus pass of files that are left for a phone, whichever of
// its computers takes them (relaycore/spec/PlusLend.tla): each has a BufferWay, and
// the pass is with one of them at a time. The rules are a send's. Of a phone that
// fetches them it is the phone's own, for one item (For).
type LeavePass struct {
	sp   *sharePass
	most int64
	asks chan struct{}
}

// NewLeavePass is that of ctx (WithPasses) for transfer, until End.
func NewLeavePass(ctx context.Context, transfer string) *LeavePass {
	p := &LeavePass{sp: newSharePass(ctx), most: MaxShareOf(ctx), asks: make(chan struct{}, 1)}
	p.sp.transfer = transfer
	return p
}

// Used: the files are at the computer of b, and Pays said so of their last bytes.
func (p *LeavePass) Used(b *BufferWay) {
	p.asks <- struct{}{}
	defer func() { <-p.asks }()
	b.way.mu.Lock()
	b.way.used = true // its share says so as it ends
	b.way.mu.Unlock()
	if p.sp.held != nil && p.sp.at == b.way { // else the computer's own paid
		p.sp.from.Drop(p.sp.held)
		p.sp.held = nil
	}
}

// For has the pass lent for transfer from now on, a phone's fetch of one item. lends
// runs before each time that one is lent.
func (p *LeavePass) For(transfer string, lends func()) {
	p.asks <- struct{}{}
	defer func() { <-p.asks }()
	p.sp.transfer, p.sp.lends = transfer, lends
}

// Lent names the pass that a computer has now ("": none has).
func (p *LeavePass) Lent() string {
	p.asks <- struct{}{}
	defer func() { <-p.asks }()
	if p.sp.at == nil {
		return ""
	}
	return passName(p.sp.held)
}

func passName(h *HeldPass) string {
	if h == nil {
		return ""
	}
	id := ShareID(h.Pass)
	return hex.EncodeToString(id[:])
}

// Fetched: what the pass called name brought is on this phone. That one is used up,
// lent by b now or before the app was started again; no other is, where it is gone.
func (p *LeavePass) Fetched(ctx context.Context, b *BufferWay, name string) {
	if p.Lent() == name {
		p.Used(b)
		return
	}
	p.asks <- struct{}{}
	defer func() { <-p.asks }()
	if p.sp.have(ctx) && passName(p.sp.held) == name {
		p.sp.from.Drop(p.sp.held)
		p.sp.held = nil
	}
}

// Free is whether the pass was with the computer of b, which took nothing: b ends,
// and the next computer that asks has the pass once the share there is over.
func (p *LeavePass) Free(b *BufferWay) bool {
	p.asks <- struct{}{}
	defer func() { <-p.asks }()
	if p.sp.held == nil || p.sp.at != b.way {
		return false
	}
	b.e.drains.Go(func() {
		b.way.close()
		p.asks <- struct{}{}
		p.sp.at = nil
		<-p.asks
		_ = b.d.Close()
	})
	return true
}

// End has the pass back where it is not used up. finished: the files are at a
// computer, or the phone has them.
func (p *LeavePass) End(finished bool) {
	p.asks <- struct{}{}
	defer func() { <-p.asks }()
	h := p.sp.held
	switch {
	case h == nil:
	case finished && h.Bound(): // a send of these files came by the relay for the most part
		p.sp.from.Drop(h)
		p.sp.held = nil
	case finished:
		h.For, h.Arrived = "", 0
	}
	_ = p.sp.giveBack(nil) // not written, the store has it as it was when it was taken
	p.sp.from = nil        // whoever asks still takes none
}

// Pays is whether what c, a session of b, carries now goes by a relay with a pass:
// this device's, or the computer's own.
func (b *BufferWay) Pays(c push.Conn) bool {
	s, ok := c.(*inboxSession)
	if !ok {
		return false
	}
	n, ok := s.c.(interface{ Info() nfnet.Info })
	b.way.mu.Lock()
	defer b.way.mu.Unlock()
	return ok && b.way.second && n.Info().Path == agent.PathRelayed
}

// NewBufferWay is one, until Close. deposit is the phone's word (nil: it is the
// phone's way), and pass what a share there may be opened with (nil: nothing).
// relayOnly: no address of this device is sent.
func NewBufferWay(ctx context.Context, g push.Grant, deposit []byte, pass *LeavePass, relayOnly bool) (*BufferWay, error) {
	e := envOf(ctx)
	d, err := newSessionDialer(e, e.nf1Config(g.Address.Relay))
	if err != nil {
		return nil, err
	}
	b := &BufferWay{e: e, d: d}
	b.way = &inboxWay{e: e, d: d, grant: g, id: push.FetchID, left: func() int64 { return b.left },
		target: nfnet.Target{Kind: nfnet.AddressTarget, Address: g.Address}, mode: e.nf1Mode(relayOnly), one: make(chan struct{}, 1)}
	if deposit != nil {
		b.way.code = func(rw io.ReadWriter, left int64, again bool, pass []byte) (code string, err error) {
			what := push.BufferPut
			if again {
				what = push.BufferPay
			}
			if err := g.OpenBuffer(rw, what); err != nil {
				return "", asRefusal(err)
			}
			if again {
				code, err = push.AskBufferSharePass(rw, deposit, left, pass)
			} else {
				code, err = push.AskBufferShare(rw, deposit, left)
			}
			return code, asRefusal(err)
		}
	}
	if pass != nil {
		b.way.pass, b.way.most, b.way.asks = pass.sp, pass.most, pass.asks
	}
	return b, nil
}

// noBuffer is push.ErrNoBuffer among a refusal's words.
const noBuffer = "no_buffer"

// asRefusal is the computer's word as inboxWay reads it: a refusal, after which
// it asks no more.
func asRefusal(err error) error {
	if errors.Is(err, push.ErrMayLend) { // it is asked again
		return err
	}
	if errors.Is(err, push.BufferRefusal(InboxPassHeld)) { // by the share of a computer that the pass was with before
		return errNoShare
	}
	if no, ok := errors.AsType[push.BufferRefusal](err); ok {
		return &xfer.Refusal{Word: string(no), Message: no.Error()}
	}
	if errors.Is(err, push.ErrNoBuffer) {
		return &xfer.Refusal{Word: noBuffer, Message: err.Error()}
	}
	return err
}

// Ask opens a small message: it goes over the relay, and is good for a question.
func (b *BufferWay) Ask(ctx context.Context) (push.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, openBound)
	defer cancel()
	return b.d.message(ctx, b.way.target, false)
}

// Open opens a session, to move left bytes by. Its error is a
// push.BufferRefusal when the computer refused.
func (b *BufferWay) Open(ctx context.Context, left int64) (push.Conn, error) {
	b.left = left
	var c nf1Session
	ended, err := b.opens.Open(ctx, func(ctx context.Context, extra bool) (err error) {
		bound, cancel := context.WithTimeout(ctx, openBound)
		defer cancel()
		c, err = b.way.open(bound, extra)
		return err
	})
	if no, ok := errors.AsType[*xfer.Refusal](err); ok {
		if no.Word == noBuffer {
			return nil, push.ErrNoBuffer
		}
		if e, ok := errors.AsType[ErrInboxRelay](err); ok {
			if none, _ := errors.AsType[ErrNoPass](e.NoPass); none.Why == NoPassDown { // another try may have one
				return nil, push.BufferRefusal(InboxPassDown)
			}
			if e.NoPass != nil {
				return nil, fmt.Errorf("%w (Plus: %w)", push.BufferRefusal(no.Word), e.NoPass)
			}
		}
		return nil, push.BufferRefusal(no.Word)
	}
	if err != nil {
		return nil, err
	}
	return &inboxSession{Conn: c, c: c, ended: ended}, nil
}

// Close ends the way, once nothing runs on it. over is closed once the computer knows
// what became of the pass.
func (b *BufferWay) Close() (over <-chan struct{}) {
	done := make(chan struct{})
	b.e.drains.Go(func() {
		b.way.close()
		close(done)
		_ = b.d.Close()
	})
	return done
}
