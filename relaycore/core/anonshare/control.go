// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/nfltr/nfltr/relaycore/core/pair"
)

// The sealed control frames' largest bodies (the relay's maxBody): an
// ADDRESS is one nf1 address and its AEAD tag, a WORD a control word.
const (
	maxAddressFrame = 1 << 10
	maxWordFrame    = 64 << 10
)

// errNotRole is a Session call the other role makes (SendAddress at the
// receiver, RecvAddress at the sender).
var errNotRole = errors.New("anonshare: the other side's call (the sender sends the address, the receiver reads it)")

// errAddressSent is a second SendAddress: its nonce is used once.
var errAddressSent = errors.New("anonshare: the address was already sent (one ADDRESS per session)")

// Session is a confirmed share's control session
// (W1, W3, W4): the sender's
// one ADDRESS, AEAD-sealed (RFC 5116, AES-256-GCM) under the "address S->R"
// key with nonce 0, and WORD frames either way under the direction's
// "control" key with sequence-number nonces (RFC 8446 5.3), each with
// sid_output as associated data. A frame that fails to open, a replayed,
// reordered or second ADDRESS and a frame of the wrong kind are ErrRecord,
// and the read side stays failed. The data goes over nf1, not here.
type Session struct {
	mb     Mailbox
	sid    []byte
	sender bool
	addr   cipher.AEAD
	out    cipher.AEAD
	in     cipher.AEAD
	// peerParks: the other end knows a pause (adPark).
	peerParks bool

	// smu and rmu are the send and read sides, one slot each, waited
	// with the caller's ctx, (a mutex held across a mailbox
	// wait would freeze a synctest bubble).
	smu      chan struct{}
	sentAddr bool
	outSeq   uint64
	unsent   []Frame // sealed words the mailbox had no carrier for in their ctx's time
	parkOut  bool    // PARK is sealed, its BACK not yet

	rmu     chan struct{}
	gotAddr bool
	inSeq   uint64
	rerr    error
}

func newSession(mb Mailbox, h handshake, sender bool) (*Session, error) {
	if m := boxOf(mb); m != nil {
		m.pairs()
	}
	s := &Session{mb: mb, sid: h.sidOut, sender: sender, peerParks: h.parks, smu: make(chan struct{}, 1), rmu: make(chan struct{}, 1)}
	out, in := h.k.ctlToS, h.k.ctlToR
	if sender {
		out, in = h.k.ctlToR, h.k.ctlToS
	}
	for _, x := range []struct {
		dst *cipher.AEAD
		key []byte
	}{{&s.addr, h.k.addr}, {&s.out, out}, {&s.in, in}} {
		var err error
		if *x.dst, err = gcm(x.key); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// gcm is a session key's AES-256-GCM (platformGCM: the browser's own AES
// where it has one, gcm_js.go).
func gcm(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return platformGCM(key, g), nil
}

// lock takes the one-slot lock mu, or ends with ctx.
func lock(ctx context.Context, mu chan struct{}) error {
	select {
	case mu <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// seqNonce is sequence number n as a GCM nonce (RFC 8446 5.3, with no IV:
// every key is used one way only).
func seqNonce(n uint64) []byte {
	var b [12]byte
	binary.BigEndian.PutUint64(b[4:], n)
	return b[:]
}

// Mailbox is the session's mailbox.
func (s *Session) Mailbox() Mailbox { return s.mb }

// Sender reports whether this is the sender's side.
func (s *Session) Sender() bool { return s.sender }

// SIDOutput is the session's keyed id, sid_output (cpace-v4.md).
func (s *Session) SIDOutput() []byte { return slices.Clone(s.sid) }

// SendAddress sends the sender's one ADDRESS: addr sealed under k_addr,
// nonce 0. A second call, or one at the receiver, sends nothing.
func (s *Session) SendAddress(ctx context.Context, addr []byte) error {
	if !s.sender {
		return errNotRole
	}
	if len(addr)+s.addr.Overhead() > maxAddressFrame {
		return fmt.Errorf("anonshare: an address of %d bytes (at most %d)", len(addr), maxAddressFrame-s.addr.Overhead())
	}
	if err := lock(ctx, s.smu); err != nil {
		return err
	}
	defer func() { <-s.smu }()
	if s.sentAddr {
		return errAddressSent
	}
	s.sentAddr = true
	return s.mb.Send(ctx, Frame{FrameAddress, s.addr.Seal(nil, seqNonce(0), addr, s.sid)})
}

// RecvAddress reads the sender's ADDRESS (receiver only). One that fails
// to open, a second one and any other frame are ErrRecord; a CLOSE is its
// error.
func (s *Session) RecvAddress(ctx context.Context) ([]byte, error) {
	if s.sender {
		return nil, errNotRole
	}
	if err := lock(ctx, s.rmu); err != nil {
		return nil, err
	}
	defer func() { <-s.rmu }()
	return s.read(ctx, FrameAddress, func(body []byte) ([]byte, error) {
		if s.gotAddr {
			return nil, ErrRecord // nonce 0 opens once
		}
		s.gotAddr = true
		return s.addr.Open(nil, seqNonce(0), body, s.sid)
	})
}

// SendWord sends w sealed under this direction's control key and its next
// sequence number.
func (s *Session) SendWord(ctx context.Context, w []byte) error {
	return s.sendWord(ctx, FrameWord, w)
}

func (s *Session) sendWord(ctx context.Context, kind FrameKind, w []byte) error {
	if len(w)+s.out.Overhead() > maxWordFrame {
		return fmt.Errorf("anonshare: a control word of %d bytes (at most %d)", len(w), maxWordFrame-s.out.Overhead())
	}
	if err := lock(ctx, s.smu); err != nil {
		return err
	}
	defer func() { <-s.smu }()
	switch kind {
	case FramePark:
		s.parkOut = true
	case FrameBack:
		if !s.parkOut { // its PARK was never sealed: nobody knows of a pause
			return nil
		}
		s.parkOut = false
	}
	s.unsent = append(s.unsent, Frame{kind, s.out.Seal(nil, seqNonce(s.outSeq), w, s.sid)})
	s.outSeq++
	for len(s.unsent) > 0 { // a word no carrier took goes before the next one: its number is used
		if err := s.mb.Send(ctx, s.unsent[0]); err != nil {
			if !errors.Is(err, errNotTaken) {
				s.unsent = s.unsent[1:]
			}
			return err
		}
		s.unsent = s.unsent[1:]
	}
	return nil
}

// RecvWord reads the peer's next WORD. One that fails to open (tampered,
// replayed, reordered) and any other frame are ErrRecord; a CLOSE is its
// error (ErrPeerFailed, ErrIncomplete, ErrCancelled, ErrPeerSuspended).
func (s *Session) RecvWord(ctx context.Context) ([]byte, error) {
	if err := lock(ctx, s.rmu); err != nil {
		return nil, err
	}
	defer func() { <-s.rmu }()
	return s.read(ctx, FrameWord, func(body []byte) ([]byte, error) {
		w, err := s.in.Open(nil, seqNonce(s.inSeq), body, s.sid)
		if err == nil {
			s.inSeq++
			s.peerPause(w)
		}
		return w, err
	})
}

// read reads one frame of kind want and opens it; s.rmu is held.
func (s *Session) read(ctx context.Context, want FrameKind, open func([]byte) ([]byte, error)) ([]byte, error) {
	if s.rerr != nil {
		return nil, s.rerr
	}
	f, err := s.mb.Recv(ctx)
	if err != nil {
		return nil, err
	}
	kind := f.Kind
	if parkFrame(kind) { // a word on a frame kind the relay reads: what it says is under its seal
		kind = FrameWord
	}
	switch kind {
	case want:
	case FrameClose:
		s.rerr = peerCloseErr(string(f.Body))
		return nil, s.rerr
	default:
		s.rerr = ErrRecord
		return nil, s.rerr
	}
	b, err := open(f.Body)
	if err != nil {
		s.rerr = ErrRecord
		return nil, s.rerr
	}
	return b, nil
}

// Close sends CLOSE with reason (ReasonDone, ReasonFailed, ...).
func (s *Session) Close(ctx context.Context, reason string) error {
	return s.mb.Send(ctx, Frame{FrameClose, []byte(reason)})
}

// Pair is s as core/pair's Channel port over WORD: each word is its type's length, the type, then the body.
func (s *Session) Pair() pair.Channel { return sessionPair{s} }

type sessionPair struct{ s *Session }

func (p sessionPair) Send(ctx context.Context, t pair.RecType, body []byte) error {
	if len(t) > maxType {
		return fmt.Errorf("anonshare: a record type over %d bytes", maxType)
	}
	return p.s.SendWord(ctx, append(append([]byte{byte(len(t))}, t...), body...)) // #nosec G115 -- len(t) <= maxType
}

func (p sessionPair) Recv(ctx context.Context) (pair.RecType, []byte, error) {
	w, err := p.s.RecvWord(ctx)
	if err != nil {
		return "", nil, err
	}
	if len(w) == 0 || int(w[0]) > maxType || len(w) < 1+int(w[0]) {
		return "", nil, ErrRecord
	}
	return pair.RecType(w[1 : 1+w[0]]), w[1+w[0]:], nil
}
