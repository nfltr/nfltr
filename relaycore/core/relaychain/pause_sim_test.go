// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaychain_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// TestChainPausedCodeIsCountedOnce: a code entered through another relay
// while its sender is paused pairs minutes later, and the entry charges the
// receiver's network by how it ended: nothing for a pair, a failed claim for
// a sender that never came back.
func TestChainPausedCodeIsCountedOnce(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		back time.Duration // when the sender is back, from the claim; 0: never
	}{{"the sender comes back", 8 * time.Minute}, {"it does not", 0}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
				defer cancel()
				n := memnettest.NewNet(1)
				lim := anonshare.DefaultLimits
				lim.FailedClaims = 1
				home, entry := anonrelaytest.NewSim(t, n, "r3.sim", lim, nil), anonrelaytest.NewSim(t, n, "r7.sim", lim, nil)
				l := relaylist.List{CodeRelayDigits: 1, Relays: []relaylist.Relay{{ID: 3, URL: home.URL, Pin: home.IDPin()}, {ID: 7, URL: entry.URL, Pin: entry.IDPin()}}}
				anonrelaytest.Chain(t, func() relaylist.List { return l }, map[int]*anonrelaytest.Relay{3: home, 7: entry})
				at := anonshare.At{Relay: 3, Digits: 1}
				o, err := (&anonshare.Client{HTTP: home.Client(), Base: home.URL, At: at}).Open(ctx, anonshare.KindShare, 0)
				if err != nil {
					t.Fatal(err)
				}
				smb := o.Mailbox.(*anonshare.HTTPMailbox)
				defer func() { _ = smb.Close() }()
				num, _ := l.Number(3, o.Channel)
				code, pw, _ := anonshare.NewCode(num)
				sd := anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: o.SID, Password: pw, Form: anonshare.FormWords}, time.Now(), nil)
				sent := make(chan error, 1)
				go func() { _, err := sd.Exchange(ctx, smb); sent <- err }()
				if err := smb.Park(ctx); err != nil {
					t.Fatal(err)
				}
				rnum, rpw, _ := anonshare.ParseCode(code)
				_, ch, _ := relaylist.Split(rnum, 1)
				rmb, sid, err := (&anonshare.Client{HTTP: entry.Client(), Base: entry.URL, HomeBase: home.URL, At: at}).ClaimVia(ctx, ch)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = rmb.Close() }()
				if c.back > 0 {
					defer time.AfterFunc(c.back, func() { _ = smb.Back(ctx) }).Stop()
				}
				spent := func() bool {
					done, err := entry.RV.AllowClaim(source)
					if err == nil {
						done(false)
					}
					return errors.Is(err, anonshare.ErrBudget)
				}
				early := make(chan bool, 1)
				defer time.AfterFunc(7*time.Minute, func() { early <- spent() }).Stop()
				_, err = anonshare.ReceiveSession(ctx, rmb, anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: rpw, Form: anonshare.FormWords}, nil)
				time.Sleep(time.Second)
				if !<-early {
					t.Error("a claim whose sender is away is not counted at the entry")
				}
				if c.back == 0 {
					if !errors.Is(err, anonshare.ErrPauseOver) || !spent() {
						t.Fatalf("the receiver read %v; its claim counts as failed: %v", err, spent())
					}
					return
				}
				if serr := <-sent; err != nil || serr != nil {
					t.Fatalf("the pairing: receiver %v, sender %v", err, serr)
				}
				if spent() {
					t.Error("a claim that paired after the pause is charged as a failed one")
				}
			})
		})
	}
}

// source is the network every party of an anonrelaytest relay comes from.
var source = netip.MustParseAddr("127.0.0.1")
