// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/send/share"
)

// How long a session lasts (send/spec/PeerLife.tla). The relay holds a box for
// it, ends that when its own time is over, and carries the session only with
// it. A session on a direct path needs no box: it goes on without one, and when
// that path dies the two open another through their pairing and bind the same
// address to it, so that the session moves to the relay as if its first box
// had lived.

// endingSoon is how long before the relay ends a relayed session the app is
// told; half the relay's time when that is shorter.
const endingSoon = 5 * time.Minute

// Ending receives how long is left, once, 5 minutes before the relay ends a
// session that it carries: time to call Meet for the next one, or to offer a
// new code. A session on a direct path has no end, so nothing comes for it; if
// it falls back to the relay within those minutes, what is left comes then.
// Nothing comes either at a relay that sets no limit.
func (s *Session) Ending() <-chan time.Duration { return s.ending }

// warn is Ending for a box that lives for life from now, until it is over.
func (s *Session) warn(life time.Duration, over <-chan struct{}) {
	if life <= 0 {
		return
	}
	ends := time.Now().Add(life)
	soon := time.NewTimer(life - min(endingSoon, life/2))
	defer soon.Stop()
	select {
	case <-soon.C:
	case <-over:
		return
	}
	for lost := s.direct(); alive(lost); lost = s.direct() {
		select {
		case <-lost:
		case <-over:
			return
		}
	}
	select {
	case <-s.ending: // an earlier box's, which nobody took
	default:
	}
	s.ending <- time.Until(ends)
}

// direct is closed once the direct path that the session is on died; nil: it
// is on none.
func (s *Session) direct() <-chan struct{} {
	select {
	case <-s.up:
		if s.datagrams != nil {
			return s.datagrams.Lost()
		}
	default:
	}
	return nil
}

func alive(path <-chan struct{}) bool {
	if path == nil {
		return false
	}
	select {
	case <-path:
		return false
	default:
		return true
	}
}

// outlives reports whether the session goes on though its box ended with err:
// it is on a direct path, or that path died just now and the relay's time was
// over before the session was back there (PeerLife.tla BoxEnds).
func (s *Session) outlives(err error) bool {
	path := s.direct()
	if s.ctx.Err() != nil || path == nil || !alive(path) && !errors.Is(err, anonshare.ErrExpired) {
		return false
	}
	s.mu.Lock()
	mb := s.mb
	s.box, s.mb = nil, nil
	s.mu.Unlock()
	_ = mb.Close()
	go s.unboxed()
	return true
}

// unboxed gets the session another box once its direct path died.
func (s *Session) unboxed() {
	for path := s.direct(); alive(path); path = s.direct() {
		select {
		case <-path:
		case <-s.done:
			return
		}
	}
	select { // its streams' own end takes the path with it
	case <-s.down:
		return
	case <-s.done:
		return
	case <-time.After(time.Second):
	}
	select {
	case <-s.pairs.got:
	default:
		s.end(errNoPairing)
		return
	}
	k, err := s.pairs.kept.open()
	for o := s.forBox(); err == nil; {
		if s.host {
			_, err = o.host(s.ctx, k)
		} else {
			_, err = o.guest(s.ctx, k)
		}
		if err == nil || refusal(err) != "" {
			break
		}
		select { // no network yet: the path under the streams bounds this (detach)
		case <-time.After(time.Second):
			err = nil
		case <-s.done:
			return
		}
	}
	if err != nil {
		s.end(err)
	}
}

// forBox are s's Options with which a meeting opens a box for s, and no
// session of its own.
func (s *Session) forBox() Options {
	o := s.o
	o.boxFor = s
	return o
}

// offerBox is Offer for a session that is up: the session it returns is the
// box's wait for the other side alone.
func (o Options) offerBox(ctx context.Context) (string, *Session, error) {
	op, err := o.client().Open(ctx, anonshare.KindShare, 0)
	if err != nil {
		return "", nil, o.fail(ctx, err)
	}
	n := newSession(o, op.Mailbox.(*anonshare.HTTPMailbox))
	if n.mb.Signal() {
		return "", nil, n.abandon(ctx, anonshare.ErrPaused)
	}
	code, sd, err := sender(op)
	if err != nil {
		return "", nil, n.abandon(ctx, err)
	}
	go func() {
		box, err := share.Offer(n.ctx, sd, n.mb, o.boxFor.addr)
		if err != nil {
			n.end(err)
			return
		}
		o.boxFor.boxed(n.mb, box)
		close(n.up)
	}()
	return code, n, nil
}

// joinBox is Join for a session that is up.
func (o Options) joinBox(ctx context.Context, code string) (*Session, error) {
	channel, pw, err := split(code)
	if err != nil {
		return nil, o.fail(ctx, err)
	}
	mb, sid, err := o.client().ClaimChannel(ctx, channel)
	if err != nil {
		return nil, o.fail(ctx, err)
	}
	n := newSession(o, mb)
	box, target, err := share.Claim(ctx, mb, secretOf(sid, pw), o.relay())
	if err != nil {
		return nil, n.abandon(ctx, err)
	}
	if target.Address.RID != o.boxFor.rid {
		n.mu.Lock()
		n.box = box
		n.mu.Unlock()
		return nil, n.abandon(ctx, anonshare.ErrRecord)
	}
	o.boxFor.boxed(mb, box)
	return n, nil
}

// boxed gives the session its next box.
func (s *Session) boxed(mb *anonshare.HTTPMailbox, box *anonshare.Session) {
	s.mu.Lock()
	over := s.Err() != nil
	if !over {
		s.mb, s.box = mb, box
	}
	s.mu.Unlock()
	if over {
		_ = mb.Close()
		return
	}
	s.watch(box)
}

// split is a code's channel at the relay and its secret.
func split(code string) (channel int, pw []byte, err error) {
	number, pw, err := anonshare.ParseCode(code)
	if err != nil {
		return 0, nil, errors.Join(anonshare.ErrUsedOrWrong, err)
	}
	id, channel, ok := relaylist.Split(number, digits)
	if !ok || id != relaylist.Nines(digits) {
		return 0, nil, anonshare.ErrUsedOrWrong
	}
	return channel, pw, nil
}

// secretOf is the code's secret pw on the box sid.
func secretOf(sid [16]byte, pw []byte) anonshare.Secret {
	return anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: pw, Form: anonshare.FormWords}
}

// sender is the code for the box op, and the pairing that waits behind it.
func sender(op anonshare.Opened) (string, *anonshare.Sender, error) {
	code, pw, err := anonshare.NewCode(strconv.Itoa(op.Channel) + strconv.Itoa(relaylist.Nines(digits)))
	if err != nil {
		return "", nil, err
	}
	return code, anonshare.NewSender(secretOf(op.SID, pw), time.Now(), nil), nil
}

// Remove ends the session at once on both sides, because this side removes the
// other: both read ErrRemoved, and what was still on its way may be lost. Delete
// this side's Pairing with it; the other side deletes its own when it reads
// ErrRemoved, and finds nobody with it if it does not.
func (s *Session) Remove() error {
	if s.Err() != nil {
		<-s.gone
		return nil
	}
	s.say(wordRemoved, true)
	s.tell(errRemoved, wordRemoved)
	s.end(errRemoved)
	return nil
}

// A word between the two goes on a stream of the session with no header, which
// none of Open's has: sealed as all of it is, and there without a box.

// maxWord is the most bytes a word has.
const maxWord = 1 << 10

// say sends the other side w, once the two are connected. heard: and waits
// until it has it.
func (s *Session) say(w string, heard bool) bool {
	s.mu.Lock()
	m := s.mux
	s.mu.Unlock()
	if m == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(s.ctx, closeWait)
	defer cancel()
	ls, err := m.Open(ctx, nil)
	if err != nil {
		return false
	}
	_ = ls.SetWriteDeadline(time.Now().Add(closeWait))
	_, err = io.WriteString(ls, w)
	if heard && err == nil {
		cut := time.AfterFunc(closeWait, func() { _ = ls.Reset() })
		err = ls.CloseWriteSync()
		cut.Stop()
	}
	return ls.Close() == nil && err == nil
}

// hear takes a word of the other side's.
func (s *Session) hear(ls *link.Session) {
	defer ls.Close() //nolint:errcheck
	_ = ls.SetReadDeadline(time.Now().Add(stepWait))
	b, err := io.ReadAll(io.LimitReader(ls, maxWord+1))
	if err != nil {
		return // cut with the connection, which says so
	}
	switch w := string(b); {
	case w == wordDone:
		s.mu.Lock()
		s.bye = true // the end of the connection, behind all it sent, ends the session
		s.mu.Unlock()
	case w == wordRemoved:
		go s.end(errRemoved)
	case strings.HasPrefix(w, wordPair) && s.takePair(b):
	default:
		go s.end(anonshare.ErrRecord)
	}
}
