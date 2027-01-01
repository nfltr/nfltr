// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// TestFreeRelayPaused (nf1.anon.free_relay_paused): a share without a pass opens
// for signalling only (its open and claim answers say "signal"), whatever
// size it declares; the relay carries SignalBytes of its frames, and
// SignalRate a second more, and refuses the next with ErrPaused (notice 21)
// to both sides. Within that it lives as long as a word goes now and then,
// past the hour after which a share that stands still ends. A Plus pass share
// and a pair are untouched.
func TestFreeRelayPaused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		clk := newClock()
		r, _, toks, _ := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 1)
		r.SetFreeRelayPaused(true)
		if o, err := r.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{}); err != nil || o.Signal {
			t.Fatalf("a Plus pass share while paused: %v (signal %v)", err, o.Signal)
		}
		if o, err := r.Open(KindPair, ipA, 0); err != nil || o.Signal {
			t.Fatalf("a pair while paused: %v (signal %v)", err, o.Signal)
		}
		if ErrPaused.Error() != "Free relay transfers are paused: connect both devices to the same network or allow direct, or use Plus" {
			t.Fatalf("ErrPaused's text: %q", ErrPaused)
		}
		if n, _ := noticeOf(ErrPaused); n != NoticePaused || NoticePaused != 21 || !errors.Is(errOf(NoticePaused, ""), ErrPaused) || HTTPStatus(ErrPaused) != http.StatusServiceUnavailable {
			t.Fatalf("ErrPaused's notice: %d (want 21 both ways, 503)", n)
		}
		if !errors.Is(closeErr(ReasonPaused), ErrPaused) { // a side that cannot go direct tells the other
			t.Fatalf("CLOSE paused: %v, want ErrPaused", closeErr(ReasonPaused))
		}

		rv, cl, _ := carrierRelayAt(t, DefaultLimits, clk.now)
		rv.SetFreeRelayPaused(true)
		// settled: the relay saw every write to the parties return (written),
		// before the clock jumps. A party may read a frame before the relay's
		// write returns; a jump past Abandon in that gap makes the frame one
		// held for a minute, closed as no progress (its timer is due before
		// the paused frame comes) instead of ErrPaused.
		settled := func() {
			t.Helper()
			for start := time.Now(); rv.Queued() != 0; sleepIn(time.Millisecond) {
				if time.Since(start) > 10*time.Second {
					t.Fatalf("the relay still holds %d bytes after 10 s", rv.Queued())
				}
			}
		}
		share := func() (snd, rcv *HTTPMailbox) {
			t.Helper()
			o, err := cl.Open(ctx, KindShare, 5_000_000_000) // over SignalBytes: the files go direct
			if err != nil || !o.Signal || !o.Mailbox.(*HTTPMailbox).Signal() {
				t.Fatalf("a free share while paused: %v (signal %v), want it open for signalling", err, o.Signal)
			}
			snd = o.Mailbox.(*HTTPMailbox)
			t.Cleanup(func() { snd.Close() })
			rcv, _, err = cl.ClaimChannel(ctx, o.Channel)
			if err != nil || !rcv.Signal() {
				t.Fatalf("claim: %v (signal %v)", err, rcv != nil && rcv.Signal())
			}
			t.Cleanup(func() { rcv.Close() })
			confirm(t, snd, rcv)
			return snd, rcv
		}
		refused := func(what string, snd, rcv *HTTPMailbox) {
			t.Helper()
			if _, err := snd.Recv(ctx); !errors.Is(err, ErrPaused) {
				t.Fatalf("%s: the sender's end %v, want ErrPaused", what, err)
			}
			f, err := rcv.Recv(ctx)
			for err == nil && f.Kind == FrameWord {
				f, err = rcv.Recv(ctx)
			}
			if !errors.Is(err, ErrPaused) {
				t.Fatalf("%s: the receiver's end %v, want ErrPaused", what, err)
			}
		}

		// The bytes: SignalBytes pass, the frame past them ends the share.
		snd, rcv := share()
		body := make([]byte, 16<<10)
		var got int
		read := make(chan struct{})
		go func() {
			defer close(read)
			for {
				f, err := rcv.Recv(ctx)
				if err != nil || f.Kind != FrameWord {
					return
				}
				got += len(f.Body)
			}
		}()
		var err error
		for err == nil {
			err = snd.Send(ctx, Frame{FrameWord, body})
		}
		<-read
		if !errors.Is(err, ErrPaused) || got > SignalBytes+SignalRate || got < SignalBytes-2*len(body)-200 {
			t.Fatalf("past SignalBytes: %v after %d relayed, want ErrPaused after at most %d", err, got, SignalBytes)
		}
		if _, err := snd.Recv(ctx); !errors.Is(err, ErrPaused) {
			t.Fatalf("the sender's end: %v, want ErrPaused", err)
		}

		// The time: two hours with a byte every 30 s, as a receiver whose files
		// come directly sends them; then what refilled meanwhile, and no more.
		snd, rcv = share()
		word := func(body []byte) error {
			settled()
			clk.add(30 * time.Second)
			if err := snd.Send(ctx, Frame{FrameWord, body}); err != nil {
				return err
			}
			_, err := rcv.Recv(ctx)
			return err
		}
		for range 240 {
			if err := word([]byte{1}); err != nil {
				t.Fatalf("a share whose files go direct: %v", err)
			}
		}
		sent := 0
		for err = nil; err == nil && sent <= 4*SignalBytes; sent += len(body) {
			err = word(body)
		}
		if most := SignalBytes + SignalRate*30*(sent/len(body)); sent > most+len(body) || sent < most-2*len(body) {
			t.Fatalf("%d bytes relayed for a share whose files go direct, want %d", sent, most)
		}
		refused("past what refilled", snd, rcv)

		// Flipped at runtime on the same Rendezvous: off opens a free share as
		// before, on opens it for signalling again.
		rv.SetFreeRelayPaused(false)
		if o, err := cl.Open(ctx, KindShare, 0); err != nil || o.Signal || rv.FreeRelayPausedNow() {
			t.Fatalf("unpaused: %v (signal %v)", err, o.Signal)
		}
		rv.SetFreeRelayPaused(true)
		if o, err := cl.Open(ctx, KindShare, 0); err != nil || !o.Signal || !rv.FreeRelayPausedNow() {
			t.Fatalf("paused again: %v (signal %v)", err, o.Signal)
		}
	})
}
