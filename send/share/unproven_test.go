// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// framesOf is a box that keeps the kinds of the frames read from it.
type framesOf struct {
	*anonshare.HTTPMailbox
	mu   sync.Mutex
	came []anonshare.FrameKind
}

func (m *framesOf) Recv(ctx context.Context) (anonshare.Frame, error) {
	f, err := m.HTTPMailbox.Recv(ctx)
	if err == nil {
		m.mu.Lock()
		m.came = append(m.came, f.Kind)
		m.mu.Unlock()
	}
	return f, err
}

// Nothing of a share goes to a receiver whose code is wrong: of the sender it
// reads its half of the exchange and the end, never the address (mutant
// address-to-anyone).
func TestNoAddressBeforeTheCodeIsProven(t *testing.T) {
	t.Parallel()
	for name, wrong := range map[string]bool{
		"right code": false,
		"wrong code": true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
				defer cancel()
				l := newLab(t)
				o, err := l.client().Open(ctx, anonshare.KindShare, 64<<20)
				if err != nil {
					t.Fatal(err)
				}
				smb := o.Mailbox.(*anonshare.HTTPMailbox)
				defer smb.Close() //nolint:errcheck
				_, pw, err := anonshare.NewCode(strconv.Itoa(o.Channel) + "99")
				if err != nil {
					t.Fatal(err)
				}
				rpw := pw
				if wrong {
					if _, rpw, err = anonshare.NewCode(strconv.Itoa(o.Channel) + "99"); err != nil {
						t.Fatal(err)
					}
				}
				a, _, err := nf1.Mint(nf1Host)
				if err != nil {
					t.Fatal(err)
				}
				offered := make(chan error, 1)
				go func() {
					_, err := Offer(ctx, anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: o.SID, Password: pw, Form: anonshare.FormWords}, time.Now(), nil), smb, a)
					offered <- err
				}()
				h, sid, err := l.client().ClaimChannel(ctx, o.Channel)
				if err != nil {
					t.Fatal(err)
				}
				defer h.Close() //nolint:errcheck
				rmb := &framesOf{HTTPMailbox: h}
				_, target, err := Claim(ctx, rmb, anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: rpw, Form: anonshare.FormWords}, nf1Host)
				if serr := <-offered; errors.Is(serr, anonshare.ErrWrongGuess) != wrong {
					t.Errorf("the sender: %v", serr)
				}
				for { // what else the sender left in the box
					rctx, stop := context.WithTimeout(ctx, time.Minute)
					_, rerr := rmb.Recv(rctx)
					stop()
					if rerr != nil {
						break
					}
				}
				got := map[anonshare.FrameKind]int{}
				for _, f := range rmb.came {
					got[f]++
				}
				if sent := got[anonshare.FrameAddress] > 0; sent == wrong || (err != nil) != wrong || wrong && target.Address.Relay != "" {
					t.Errorf("the receiver read the frames %v, target %+v, %v", got, target, err)
				}
			})
		})
	}
}
