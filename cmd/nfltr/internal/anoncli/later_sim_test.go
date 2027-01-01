// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/pair"
	"github.com/nfltr/nfltr/send/share"
)

// The words of a share: what a later release adds to an OFFER or an ACCEPT is
// passed over, and a word that this release does not know ends the share at
// either side.
func TestLaterWordsOfAShare(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		word string
		took bool
	}{"a later field of the offer": {recOffer, true}, "a later word": {"PROPOSE", false}} {
		t.Run(name, func(t *testing.T) {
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
					body, _ := json.Marshal(o.Offer)
					sent <- ch.Send(w.sctx, pair.RecType(c.word), append(body[:len(body)-1], `,"later":{"x":1}}`...))
				}()
				err := w.claim()
				if c.took && err != nil || !c.took && !errors.Is(err, anonshare.ErrRecord) {
					t.Errorf("the claim: %v, want the offer taken %v", err, c.took)
				}
				if err := <-sent; c.took && err != nil {
					t.Errorf("the sender: %v", err)
				}
			})
		})
	}
	for word, refused := range map[string]bool{recAccept: false, "PERHAPS": true} {
		t.Run("the receiver says "+word, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newNF1Lab(t)
				simNF1(t, l.relay)
				o, err := Share(l.ctx, l.relay.Host, []string{tree(t)})
				must(t, err)
				ran := make(chan error, 1)
				go func() { _, err := o.Run(l.ctx, nil, func(int64) {}); ran <- err }()
				tg, err := ParseTarget(l.relay.Host, o.Code)
				must(t, err)
				in, err := Claim(l.ctx, tg)
				must(t, err)
				must(t, in.ch.Send(l.ctx, pair.RecType(word), []byte(`{"later":1}`)))
				if !refused {
					bubbleSleep(time.Second)
					select {
					case err := <-ran:
						t.Errorf("the sender ended on an answer with a later field: %v", err)
						return
					default:
					}
					in.Close()
				}
				if err := <-ran; errors.Is(err, anonshare.ErrRecord) != refused {
					t.Errorf("the sender ended with %v, want the word refused %v", err, refused)
				}
			})
		})
	}
}
