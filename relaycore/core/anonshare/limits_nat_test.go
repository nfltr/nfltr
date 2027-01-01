// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// natLimits: a relay of 200 sessions, where one source has 50 senders
// waiting at most, and an hourly budget that does not get in the way.
func natLimits() Limits {
	lim := DefaultLimits
	lim.Sessions, lim.PerHour = 200, 1000
	return lim
}

// fillWaiting opens shares at source 1 until it has every sender waiting
// that natLimits lets one source have, and checks the next is refused.
func fillWaiting(t *testing.T, r *Rendezvous) []Opened {
	t.Helper()
	var os []Opened
	for range 50 {
		o, err := r.Open(KindShare, ip(1), 0)
		if err != nil {
			t.Fatalf("sender %d: %v", len(os)+1, err)
		}
		os = append(os, o)
	}
	_, err := r.Open(KindShare, ip(1), 0)
	wantRefusal(t, "a 51st waiting sender", err, "this network", "at most 50", "share again")
	return os
}

// receiveAt claims o's share from source 1 with its code, runs both
// handshakes, and carries words to the receiver up to the sender's CLOSE.
func receiveAt(t *testing.T, r *Rendezvous, o Opened) {
	t.Helper()
	code, pw, err := NewCode(numberOf(o))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sent := make(chan res, 1)
	go func() {
		c, err := NewSender(Secret{KindShare, o.SID, pw, FormWords}, time.Now(), time.Now).Exchange(ctx, o.Mailbox)
		sent <- res{c, err}
	}()
	num, rpw, err := ParseCode(code)
	if err != nil {
		t.Fatal(err)
	}
	mb, sid, err := r.ClaimChannel(channelOf(num), At{}, ip(1))
	if err != nil {
		t.Fatalf("a receiver of the full network was refused: %v", err)
	}
	rc, err := ReceiveSession(ctx, mb, Secret{KindShare, sid, rpw, FormWords}, time.Now)
	s := <-sent
	if err != nil || s.err != nil {
		t.Fatalf("handshake: sender %v, receiver %v", s.err, err)
	}
	go func() {
		for _, w := range []string{"one", "two", "three"} {
			if err := s.c.SendWord(ctx, []byte(w)); err != nil {
				sent <- res{nil, err}
				return
			}
		}
		sent <- res{nil, s.c.Close(ctx, ReasonDone)}
	}()
	for _, want := range []string{"one", "two", "three"} {
		if w, err := rc.RecvWord(ctx); err != nil || string(w) != want {
			t.Fatalf("the receiver got %q %v, want %q", w, err, want)
		}
	}
	if w, err := rc.RecvWord(ctx); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("after the sender's close: %q %v", w, err)
	}
	if s := <-sent; s.err != nil {
		t.Fatalf("the sender: %v", s.err)
	}
}

// TestFullNetworkStillReceives: one address (a carrier's NAT, an office)
// with every sender it may have waiting refuses its next sender, never a
// receiver: one there takes a share of the same network, or one from
// elsewhere, to its end.
func TestFullNetworkStillReceives(t *testing.T) {
	t.Parallel()
	for name, own := range map[string]bool{"a code of its own network": true, "a code from elsewhere": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := NewRendezvous(natLimits(), nil)
				o := fillWaiting(t, r)[0]
				if !own {
					var err error
					if o, err = r.Open(KindShare, ip(2), 0); err != nil {
						t.Fatal(err)
					}
				}
				receiveAt(t, r, o)
			})
		})
	}
}
