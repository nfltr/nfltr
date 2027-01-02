// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relaycore/core/pair"
)

// controlPair runs Exchange on sb and ReceiveSession on rb with sec.
func controlPair(t *testing.T, ctx context.Context, sb, rb Mailbox, sec Secret) (sd, rv *Session) {
	t.Helper()
	clk := newClock()
	type out struct {
		s   *Session
		err error
	}
	ch := make(chan out, 1)
	go func() { s, err := NewSender(sec, clk.now(), clk.now).Exchange(ctx, sb); ch <- out{s, err} }()
	rv, err := ReceiveSession(ctx, rb, sec, clk.now)
	o := <-ch
	if o.err != nil || err != nil {
		t.Fatalf("handshake: sender %v, receiver %v", o.err, err)
	}
	return o.s, rv
}

// TestControlThroughRelay: after CPace v4 the sender's ADDRESS and WORDs
// both ways cross the relay (which forwards them unparsed) in order, both
// sides keyed by the same sid_output; a CLOSE(done) read in place of a
// WORD is ErrIncomplete (one-address-share.md W1, W3, W4).
func TestControlThroughRelay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		clk := newClock()
		r := NewRendezvous(DefaultLimits, clk.now)
		o, err := r.Open(KindShare, ipA, 0)
		if err != nil {
			t.Fatal(err)
		}
		mb, sid, err := r.ClaimChannel(o.Channel, At{}, ipB)
		if err != nil {
			t.Fatal(err)
		}
		if sid != o.SID {
			t.Fatalf("claim sid %x, open sid %x", sid, o.SID)
		}
		sd, rv := controlPair(t, ctx, o.Mailbox, mb, Secret{KindShare, o.SID, testWords, FormWords})
		if !sd.Sender() || rv.Sender() || !bytes.Equal(sd.SIDOutput(), rv.SIDOutput()) {
			t.Fatalf("roles %v %v, sid_output %x %x", sd.Sender(), rv.Sender(), sd.SIDOutput(), rv.SIDOutput())
		}
		addr := []byte("nf1-address-bytes")
		if err := sd.SendAddress(ctx, addr); err != nil {
			t.Fatal(err)
		}
		if got, err := rv.RecvAddress(ctx); err != nil || !bytes.Equal(got, addr) {
			t.Fatalf("address %q %v", got, err)
		}
		for i, w := range []string{"one", "two"} {
			if err := sd.SendWord(ctx, []byte(w)); err != nil {
				t.Fatal(err)
			}
			if got, err := rv.RecvWord(ctx); err != nil || string(got) != w {
				t.Fatalf("S->R word %d: %q %v", i, got, err)
			}
			if err := rv.SendWord(ctx, []byte("r"+w)); err != nil {
				t.Fatal(err)
			}
			if got, err := sd.RecvWord(ctx); err != nil || string(got) != "r"+w {
				t.Fatalf("R->S word %d: %q %v", i, got, err)
			}
		}
		if err := sd.Close(ctx, ReasonDone); err != nil {
			t.Fatal(err)
		}
		if _, err := rv.RecvWord(ctx); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("CLOSE(done) for a word: %v, want ErrIncomplete", err)
		}
	})
}

// TestControlAddressOnce: a second SendAddress sends nothing (nonce 0 is
// used once), the receiver refuses a second ADDRESS frame (the first one
// replayed), and each side refuses the other's address call.
func TestControlAddressOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		sb, rb := memPipe()
		sent := make(chan Frame, 64)
		sd, rv := controlPair(t, ctx, tap{Mailbox: sb, sent: sent}, rb, v4Secret())
		for len(sent) > 0 { // the handshake's
			<-sent
		}
		if err := sd.SendAddress(ctx, []byte("a")); err != nil {
			t.Fatal(err)
		}
		if err := sd.SendAddress(ctx, []byte("b")); !errors.Is(err, errAddressSent) {
			t.Fatalf("second SendAddress: %v", err)
		}
		if len(sent) != 1 {
			t.Fatalf("%d frames sent, want the one ADDRESS", len(sent))
		}
		if err := rv.SendAddress(ctx, []byte("a")); !errors.Is(err, errNotRole) {
			t.Fatalf("receiver's SendAddress: %v", err)
		}
		if _, err := sd.RecvAddress(ctx); !errors.Is(err, errNotRole) {
			t.Fatalf("sender's RecvAddress: %v", err)
		}
		if got, err := rv.RecvAddress(ctx); err != nil || string(got) != "a" {
			t.Fatalf("address %q %v", got, err)
		}
		if err := sb.Send(ctx, <-sent); err != nil { // the relay replays it
			t.Fatal(err)
		}
		if _, err := rv.RecvAddress(ctx); !errors.Is(err, ErrRecord) {
			t.Fatalf("second ADDRESS: %v, want ErrRecord", err)
		}
	})
}

// TestControlTampered: a changed ADDRESS or WORD fails to open: ErrRecord,
// and the read side stays failed.
func TestControlTampered(t *testing.T) {
	t.Parallel()
	for _, kind := range []FrameKind{FrameAddress, FrameWord} {
		t.Run(string(kind), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx := tctx(t)
				sb, rb := memPipe()
				flip := func(f Frame) Frame {
					if f.Kind == kind {
						f.Body = slices.Clone(f.Body)
						f.Body[len(f.Body)-1] ^= 1
					}
					return f
				}
				sd, rv := controlPair(t, ctx, sb, tap{Mailbox: rb, recv: flip}, v4Secret())
				var err error
				if kind == FrameAddress {
					if err := sd.SendAddress(ctx, []byte("addr")); err != nil {
						t.Fatal(err)
					}
					_, err = rv.RecvAddress(ctx)
				} else {
					if err := sd.SendWord(ctx, []byte("word")); err != nil {
						t.Fatal(err)
					}
					_, err = rv.RecvWord(ctx)
				}
				if !errors.Is(err, ErrRecord) {
					t.Fatalf("tampered %s: %v, want ErrRecord", kind, err)
				}
				if _, err := rv.RecvWord(ctx); !errors.Is(err, ErrRecord) {
					t.Fatalf("after a failed open: %v, want ErrRecord", err)
				}
			})
		})
	}
}

// TestControlWordReplayReordered: a WORD replayed, or one sealed under a
// later sequence number than the next, is ErrRecord (RFC 8446 5.3 nonces).
func TestControlWordReplayReordered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		sb, rb := memPipe()
		sent := make(chan Frame, 64)
		sd, rv := controlPair(t, ctx, tap{Mailbox: sb, sent: sent}, rb, v4Secret())
		for len(sent) > 0 {
			<-sent
		}
		if err := sd.SendWord(ctx, []byte("w0")); err != nil {
			t.Fatal(err)
		}
		if got, err := rv.RecvWord(ctx); err != nil || string(got) != "w0" {
			t.Fatalf("word %q %v", got, err)
		}
		if err := sb.Send(ctx, <-sent); err != nil { // replayed
			t.Fatal(err)
		}
		if _, err := rv.RecvWord(ctx); !errors.Is(err, ErrRecord) {
			t.Fatalf("replayed word: %v, want ErrRecord", err)
		}

		sd, rv = controlPair(t, ctx, sb, rb, v4Secret())
		if err := sb.Send(ctx, Frame{FrameWord, sd.out.Seal(nil, seqNonce(1), []byte("w1"), sd.sid)}); err != nil {
			t.Fatal(err)
		}
		if _, err := rv.RecvWord(ctx); !errors.Is(err, ErrRecord) {
			t.Fatalf("word 1 before word 0: %v, want ErrRecord", err)
		}
	})
}

// TestControlClose: a CLOSE read for a word is the peer's CLOSE error, as
// a Conn reads it (peerCloseErr); another frame kind is ErrRecord.
func TestControlClose(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		f    Frame
		want error
	}{
		{Frame{FrameClose, []byte(ReasonFailed)}, ErrPeerFailed},
		{Frame{FrameClose, []byte(ReasonDeclined)}, ErrIncomplete},
		{Frame{FrameClose, []byte(ReasonCancelled)}, ErrCancelled},
		{Frame{FrameClose, []byte(ReasonSuspended)}, ErrPeerSuspended},
		{Frame{FrameWord, []byte("x")}, ErrRecord},
	} {
		synctest.Test(t, func(t *testing.T) {
			ctx := tctx(t)
			sb, rb := memPipe()
			_, rv := controlPair(t, ctx, sb, rb, v4Secret())
			if err := sb.Send(ctx, c.f); err != nil {
				t.Fatal(err)
			}
			if _, err := rv.RecvWord(ctx); !errors.Is(err, c.want) {
				t.Fatalf("%s %q: %v, want %v", c.f.Kind, c.f.Body, err, c.want)
			}
		})
	}
}

// TestControlWrongCode: a wrong code through Exchange and ReceiveSession
// is ErrWrongGuess at the sender and ErrUsedOrWrong at the receiver, and
// the sender runs no second exchange (OneGuess).
func TestControlWrongCode(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		clk := newClock()
		sb, rb := memPipe()
		sec := v4Secret()
		wrong := sec
		wrong.Password = []byte("abandon-ability-able")
		sd := NewSender(sec, clk.now(), clk.now)
		ch := make(chan error, 1)
		go func() { _, err := sd.Exchange(ctx, sb); ch <- err }()
		if _, err := ReceiveSession(ctx, rb, wrong, clk.now); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("receiver: %v, want ErrUsedOrWrong", err)
		}
		if err := <-ch; !errors.Is(err, ErrWrongGuess) {
			t.Fatalf("sender: %v, want ErrWrongGuess", err)
		}
		if _, err := sd.Exchange(ctx, sb); !errors.Is(err, ErrBurned) {
			t.Fatalf("second Exchange: %v, want ErrBurned", err)
		}
	})
}

// TestControlPair: core/pair's records cross over WORD with their types.
func TestControlPair(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := tctx(t)
		sb, rb := memPipe()
		sd, rv := controlPair(t, ctx, sb, rb, v4Secret())
		if err := rv.Pair().Send(ctx, pair.RecOffer, []byte("body")); err != nil {
			t.Fatal(err)
		}
		if typ, body, err := sd.Pair().Recv(ctx); err != nil || typ != pair.RecOffer || string(body) != "body" {
			t.Fatalf("got %q %q %v", typ, body, err)
		}
	})
}
