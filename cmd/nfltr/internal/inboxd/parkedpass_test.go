// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package inboxd

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/send/push"
)

// Which pass opens a share that the free limits refuse (relaycore/spec/PlusLend.tla):
// the first question is told that one may help, the second has the one that was
// lent, and the machine's own may pay for a device that is paired with it, never
// for the holder of a link. What a pass was refused for is said by its own word.
func TestParkedPass(t *testing.T) {
	t.Parallel()
	spent := anoncli.ErrSharesSpent{Err: anonshare.ErrBudget, Day: true}
	for name, c := range map[string]struct {
		holder, lent string
		err          error
		own          bool
		word         string
	}{
		"lent":            {HolderDevice, "a pass", nil, true, ""},
		"a paired device": {HolderDevice, "", nil, true, ""},
		"a link's holder": {HolderLink, "", nil, false, ""},
		"none to be had":  {HolderDevice, "", spent, true, RefusedRelay},
		"another relay's": {HolderDevice, "a pass", anonshare.ErrNotHere, true, RefusedRelay},
		"refused":         {HolderDevice, "a pass", anonshare.ErrPass, true, anoncli.InboxPassRefused},
		"held":            {HolderDevice, "a pass", anonshare.ErrHeld, true, anoncli.InboxPassHeld},
		"not checked":     {HolderDevice, "a pass", anonshare.ErrIssuerDown, true, anoncli.InboxPassDown},
		"no answer":       {HolderDevice, "a pass", errors.New("no answer"), true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []anoncli.InboxPass
			v := &GrantServer{S: Grants{t.TempDir()}, Shares: map[string]*FallShare{}, Spent: map[string]time.Time{}}
			v.Parked.Share = func(_ context.Context, _ string, _ int64, p anoncli.InboxPass) (string, ShareRun, error) {
				got = append(got, p)
				err := c.err
				if len(got) == 1 {
					err = spent
				}
				return "code", func(ctx context.Context, _ func(), _ func(net.Conn, capaddr.Address)) error {
					<-ctx.Done()
					return ctx.Err()
				}, err
			}
			ctx, cancel := context.WithCancel(t.Context())
			var open sync.WaitGroup
			defer open.Wait()
			defer cancel()
			ask := func(pass bool, lent string) push.About {
				g := Grant{ID: "g1", Holder: c.holder, Senders: 1}
				return v.shareFor(&Serving{Ctx: ctx, Name: ParkedDoor, Open: &open}, g, g,
					push.Transfer{ID: [16]byte{1}, Sessions: 1, Share: true, Pass: pass}, []byte(lent), push.About{})
			}
			if a := ask(false, ""); a.Refused != RefusedRelay || !a.Lend {
				t.Fatalf("the first question: %+v, want a refusal that a pass may help", a)
			}
			a := ask(true, c.lent)
			if want := map[bool]string{true: "code"}[c.err == nil]; a.Share != want || a.Refused != c.word || a.Lend {
				t.Errorf("the second: %+v, want the share %q or the word %q", a, want, c.word)
			}
			if len(got) != 2 || !reflect.DeepEqual(got[0], anoncli.InboxPass{}) || string(got[1].Lent) != c.lent || got[1].Own != c.own {
				t.Errorf("opened with %+v", got)
			}
		})
	}
}

// A phone's fetch is paid by the pass that the phone lends, and by nothing else: with
// none lent the computer opens no share, also for a phone from before this, which is
// not told to ask again.
func TestAFetchIsPaidByThePhone(t *testing.T) {
	t.Parallel()
	for name, lent := range map[string]string{"lent": "a pass", "none": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []anoncli.InboxPass
			v := &GrantServer{S: Grants{t.TempDir()}, Shares: map[string]*FallShare{}, Spent: map[string]time.Time{}}
			v.Parked.Share = func(_ context.Context, _ string, _ int64, p anoncli.InboxPass) (string, ShareRun, error) {
				if got = append(got, p); len(p.Lent) == 0 && !p.Own {
					return "", nil, anoncli.ErrSharesSpent{Err: anonshare.ErrBudget, Day: true}
				}
				return "code", func(ctx context.Context, _ func(), _ func(net.Conn, capaddr.Address)) error {
					<-ctx.Done()
					return ctx.Err()
				}, nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			var open sync.WaitGroup
			defer open.Wait()
			defer cancel()
			ask := func(pass bool) push.About {
				g := Grant{ID: "g1", Holder: HolderDevice, Senders: 1}
				return v.shareFor(&Serving{Ctx: ctx, Name: ParkedDoor, Open: &open}, g, g,
					push.Transfer{ID: push.FetchID, Sessions: 1, Share: true, Pass: pass}, []byte(lent), push.About{})
			}
			if a := ask(false); a.Refused != RefusedRelay || !a.Fetch || a.Lend {
				t.Fatalf("the first question: %+v, want a refusal that only the phone's pass helps", a)
			}
			a := ask(true)
			if want := map[bool]string{true: "code"}[lent != ""]; a.Share != want || a.Fetch || a.Lend || want == "" && a.Refused != RefusedRelay {
				t.Errorf("the second: %+v, want the share %q", a, want)
			}
			if want := 1 + len(lent)/len("a pass"); len(got) != want || string(got[want-1].Lent) != lent {
				t.Errorf("opened with %+v", got)
			}
		})
	}
}
