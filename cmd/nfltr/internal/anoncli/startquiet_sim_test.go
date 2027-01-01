// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/share"
)

// TestClaimWaitsForAQuietSenderWithABound: a sender that paired and says
// nothing more, its address or its offer lost on the way, ends the claim
// after a minute, and it is told. Both sides' connections stand meanwhile,
// so nothing else ends it: the claim waited without an end.
func TestClaimWaitsForAQuietSenderWithABound(t *testing.T) {
	t.Parallel()
	for name, pairs := range map[string]func(ctx context.Context, o *Outgoing) (*anonshare.Session, error){
		"no address": func(ctx context.Context, o *Outgoing) (*anonshare.Session, error) { return o.sd.Exchange(ctx, o.mb) },
		"no offer": func(ctx context.Context, o *Outgoing) (*anonshare.Session, error) {
			return share.Offer(ctx, o.sd, o.mb, o.addr)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newNF1Lab(t)
				o, err := Share(l.ctx, l.relay.Host, []string{tree(t)})
				must(t, err)
				defer func() { _ = o.Close() }()
				told := make(chan error, 1)
				go func() {
					s, err := pairs(l.ctx, o)
					if err == nil {
						_, _, err = s.Pair().Recv(l.ctx)
					}
					told <- err
				}()
				tg, err := ParseTarget(l.relay.Host, o.Code)
				must(t, err)
				ctx, cancel := context.WithTimeout(l.ctx, 10*time.Minute)
				defer cancel()
				t0 := time.Now()
				_, err = Claim(ctx, tg)
				took := time.Since(t0)
				if !errors.Is(err, ErrSenderGone) || GoneWhy(err) == "" || took < time.Minute || took > 75*time.Second {
					t.Errorf("the claim ended after %v with %v (%q), want the sender gone after a minute", took, err, GoneWhy(err))
				}
				if err := <-told; !errors.Is(err, anonshare.ErrCancelled) && !errors.Is(err, anonshare.ErrPeerFailed) {
					t.Errorf("the sender read %v, want the receiver's CLOSE", err)
				}
			})
		})
	}
}

// TestClaimWaitsForASenderPausedBeforeItsOffer: the two paired, and the
// sender's phone suspends its app before the offer went. The claim waits as
// long as the pause lasts, and a minute for the offer once the sender is
// back: one that says nothing then is gone.
func TestClaimWaitsForASenderPausedBeforeItsOffer(t *testing.T) {
	t.Parallel()
	const away = 7 * time.Minute
	for _, c := range []struct {
		name  string
		after time.Duration // the offer, from the sender's return; 0: none
	}{{"the offer at the return", time.Second}, {"the offer 50 s after it", 50 * time.Second}, {"no offer", 0}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				w := openPauseWait(t, anonshare.DialUpgrade, 1<<10)
				defer func() {
					_ = w.o.Close()
					if w.in != nil {
						w.in.Close()
					}
				}()
				sent := make(chan error, 1)
				go func() {
					o := w.o
					s, err := share.Offer(w.sctx, o.sd, o.mb, o.addr)
					if err != nil {
						sent <- err
						return
					}
					ch := s.Pair()
					o.pause.allow(o.e, s, ch)
					if !w.s.pause() {
						sent <- errors.New("the sender could not pause")
						return
					}
					bubbleSleep(away)
					w.s.resume()
					if c.after == 0 {
						_, _, err = ch.Recv(w.sctx)
						sent <- err
						return
					}
					bubbleSleep(c.after)
					body, _ := json.Marshal(o.Offer)
					sent <- ch.Send(w.sctx, recOffer, body)
				}()
				t0 := time.Now()
				err := w.claim()
				took := time.Since(t0)
				if c.after > 0 {
					if err != nil || took < away {
						t.Errorf("the claim after %v: %v, want the offer after the pause", took, err)
					}
					if err := <-sent; err != nil {
						t.Errorf("the sender: %v", err)
					}
					return
				}
				if !errors.Is(err, ErrSenderGone) || GoneWhy(err) == "" || took < away+time.Minute || took > away+75*time.Second {
					t.Errorf("the claim ended after %v with %v (%q), want the sender gone a minute after its return", took, err, GoneWhy(err))
				}
				if err := <-sent; !errors.Is(err, anonshare.ErrCancelled) && !errors.Is(err, anonshare.ErrPeerFailed) {
					t.Errorf("the sender read %v, want the receiver's CLOSE", err)
				}
			})
		})
	}
}
