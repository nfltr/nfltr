// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/inboxgrant"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// Two computers have no camera between them: a one-time code that a person types
// carries the same four records, both ways, with no field of its own, through
// the authenticated exchange that a share's code has (CPace; ProVerif
// inbox_grant.pv "computer,no-fp"). Somebody with another code pairs nothing,
// and spends it. An app that takes it for a share's reads no share in it.
func TestPairingByATypedCode(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		typed func(code string) string
		share bool
		ok    bool
	}{
		"the code":       {func(s string) string { return s }, false, true},
		"another":        {func(string) string { other, _, _ := anonshare.NewCode("17"); return other }, false, false},
		"in a share app": {func(s string) string { return s }, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newPairLab(t)
				ctx := t.Context()
				l.door.Kind, l.door.Device = inboxgrant.KindComputer, l.door.Key
				o, err := l.c.Open(ctx, anonshare.KindShare, 1)
				if err != nil {
					t.Fatal(err)
				}
				code, password, err := anonshare.NewCode("17")
				if err != nil {
					t.Fatal(err)
				}
				took, ended := inboxgrant.Device{}, make(chan error, 1)
				go func() {
					sd := anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: o.SID, Password: password, Form: anonshare.FormWords}, time.Now(), nil)
					ended <- ShowCode(ctx, o, sd, l.door, l.key, func(_ context.Context, d inboxgrant.Device) (inboxgrant.Terms, error) {
						took = d
						return pairTerms, nil
					})
				}()
				me := aDevice(t)
				me.Kind, me.Back = inboxgrant.KindComputer, backAddress(t)
				got, terms, err := func() (d inboxgrant.Door, terms inboxgrant.Terms, err error) {
					_, password, err := anonshare.ParseCode(c.typed(code))
					if err != nil {
						return d, terms, err
					}
					mb, sid, err := l.c.ClaimChannel(ctx, o.Channel)
					if err != nil {
						return d, terms, err
					}
					sec := anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: password, Form: anonshare.FormWords}
					if c.share {
						defer mb.Close() //nolint:errcheck
						s, err := anonshare.ReceiveSession(ctx, mb, sec, nil)
						if err != nil {
							return d, terms, err
						}
						_, err = s.RecvAddress(ctx)
						return d, terms, err
					}
					return Reading{Me: func(context.Context, inboxgrant.Door) (inboxgrant.Device, error) { return me, nil }, Asked: func(inboxgrant.Door) {}}.ReadCode(ctx, mb, sec)
				}()
				if (err == nil) != c.ok || name == "another" && !errors.Is(err, anonshare.ErrUsedOrWrong) {
					t.Errorf("who typed it: %v", err)
				}
				if err := <-ended; (err == nil) != c.ok || name == "another" && !errors.Is(err, anonshare.ErrWrongGuess) {
					t.Errorf("who showed it: %v", err)
				}
				if c.ok && (!reflect.DeepEqual(terms, pairTerms) || got.Kind != "computer" || !got.Device.Equal(l.door.Key) || took.Back != me.Back || took.Kind != "computer" || !took.Key.Equal(me.Key)) {
					t.Errorf("%+v %+v, and %+v", got, terms, took)
				}
				if !c.ok && (took.Key != nil || terms.Grant != "") {
					t.Errorf("paired with %+v: %+v", took, terms)
				}
				if _, _, err := l.c.ClaimChannel(ctx, o.Channel); err == nil {
					t.Error("the code works twice")
				}
			})
		})
	}
}
