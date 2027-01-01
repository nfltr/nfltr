// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The old claim beside the new one (claim_old.go, spec/ClaimCarrier.tla
// TakeOld). It goes with claim_old.go.

// claimOld claims as the apps in the stores do: the claim as a request of
// its own, then a carrier with the token.
func claimOld(ctx context.Context, cl *Client, channel int) (*HTTPMailbox, [16]byte, error) {
	var out claimAnswer
	var sid [16]byte
	if err := cl.call(ctx, KindShare, "claim", map[string]any{"v": RecordVersion, "w": ThisWire, "channel": channel}, &out); err != nil {
		return nil, sid, err
	}
	copy(sid[:], out.SID)
	mb := cl.mailbox(KindShare, out.Token, out.QUIC, out.Drain)
	mb.opener = *out.W
	return mb, sid, nil
}

func claimNew(ctx context.Context, cl *Client, channel int) (*HTTPMailbox, [16]byte, error) {
	return cl.ClaimChannel(ctx, channel)
}

// TestOldAndNewClaim (ClaimCarrier.tla ClaimedOnce, CarrierIsClaimers;
// mutants old-claim-own-state, new-claim-own-state): an old and a new claim
// of one code, either first and both at once: one has it and its share runs
// whole, both ways; the other is told the code is used, and the relay holds
// one session.
func TestOldAndNewClaim(t *testing.T) {
	t.Parallel()
	claims := []func(context.Context, *Client, int) (*HTTPMailbox, [16]byte, error){claimOld, claimNew}
	for name, gap := range map[string][2]time.Duration{
		"the old one first": {0, time.Second},
		"the new one first": {time.Second, 0},
		"at once":           {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for range 20 { // at once: the relay's lock decides
				synctest.Test(t, func(t *testing.T) {
					rv, cl := memRelay(t, DefaultLimits)
					ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
					defer cancel()
					o, err := cl.Open(ctx, KindShare, 0)
					if err != nil {
						t.Fatal(err)
					}
					smb := o.Mailbox.(*HTTPMailbox)
					defer smb.Close()
					code, pw, _ := NewCode(numberOf(o))
					sch := make(chan res, 1)
					go func() {
						c, err := NewSender(Secret{KindShare, o.SID, pw, FormWords}, time.Now(), nil).Exchange(ctx, smb)
						sch <- res{c, err}
					}()
					num, rpw, _ := ParseCode(code)
					var mbs [2]*HTTPMailbox
					var sids [2][16]byte
					var errs [2]error
					var wg sync.WaitGroup
					for i, claim := range claims {
						wg.Go(func() {
							sleepIn(gap[i])
							mbs[i], sids[i], errs[i] = claim(ctx, cl, channelOf(num))
						})
					}
					wg.Wait()
					won := 0
					if errs[0] != nil {
						won = 1
					}
					if gap[0] != gap[1] && gap[won] != 0 {
						t.Fatalf("the later claim has the code: old %v, new %v", errs[0], errs[1])
					}
					if lost := errs[1-won]; errs[won] != nil || !errors.Is(lost, ErrUsedOrWrong) || errors.Is(lost, ErrClaimLost) {
						t.Fatalf("old %v, new %v: want one to have the code and the other told it is used", errs[0], errs[1])
					}
					defer mbs[won].Close()
					r, err := ReceiveSession(ctx, mbs[won], Secret{KindShare, sids[won], rpw, FormWords}, nil)
					s := <-sch
					if err != nil || s.err != nil {
						t.Fatalf("handshake: receiver %v, sender %v", err, s.err)
					}
					transfer(t, ctx, s.c, r, 8, nil)
					transfer(t, ctx, r, s.c, 8, nil)
					if n := rv.Len(); n != 1 {
						t.Fatalf("the relay holds %d sessions, want the one", n)
					}
				})
			}
		})
	}
}

// TestOldClaimSharesTheBudget: wrong codes by old and new claims in turn are
// charged to the one budget of the caller's address, in either order: past
// it both are refused, a live code too, which stays unused (mutant
// old-claim-free).
func TestOldClaimSharesTheBudget(t *testing.T) {
	t.Parallel()
	for name, turn := range map[string]int{"old first": 0, "new first": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				lim := DefaultLimits
				lim.FailedClaims = 6
				rv, cl := memRelay(t, lim)
				ctx := t.Context()
				o, err := cl.Open(ctx, KindShare, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer o.Mailbox.(*HTTPMailbox).Close()
				claim := func(i, channel int) error {
					f := claimOld
					if (i+turn)%2 == 1 {
						f = claimNew
					}
					mb, _, err := f(ctx, cl, channel)
					if err == nil {
						_ = mb.Close()
					}
					return err
				}
				for i := range lim.FailedClaims {
					if err := claim(i, free(rv)); !errors.Is(err, ErrUsedOrWrong) {
						t.Fatalf("wrong code %d: %v, want ErrUsedOrWrong", i+1, err)
					}
				}
				for i := range 2 {
					if err := claim(i, o.Channel); !errors.Is(err, ErrBudget) {
						t.Fatalf("claim %d past the budget: %v, want ErrBudget", i+1, err)
					}
				}
				if _, _, err := rv.ClaimEnd(KindShare, &Claim{W: &ThisWire, Channel: o.Channel}, ipA); err != nil {
					t.Fatalf("the refused claims used the code: %v", err)
				}
			})
		})
	}
}

// TestOldClaimAnswers: what the apps in the stores read of the relay's
// answers: the token and the opener's range, a used code by its notice, a
// request that is no claim as an update, and no end for an id sent along
// with an old claim.
func TestOldClaimAnswers(t *testing.T) {
	t.Parallel()
	rv := NewRendezvous(DefaultLimits, nil)
	o, err := rv.Open(KindShare, ipA, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("A", 21) + "Q=="
	used, _ := noticeOf(ErrUsedOrWrong)
	told := 0
	post := func(body map[string]any) (code int, out struct {
		SID    []byte
		Token  string
		W      *Wire
		Notice Notice
	}) {
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		ServeClaim(w, httptest.NewRequest(http.MethodPost, "/s/v1/claim", strings.NewReader(string(b))), rv, KindShare, ipB, func() { told++ })
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", w.Body, err)
		}
		return w.Code, out
	}
	for what, body := range map[string]map[string]any{
		"no wire":        {"v": 1, "channel": o.Channel},
		"by its sid":     {"v": 1, "w": ThisWire, "sid": o.SID[:]},
		"another record": {"v": 2, "w": ThisWire, "channel": o.Channel},
	} {
		if _, out := post(body); out.Notice != NoticeUpdate || told != 0 {
			t.Errorf("%s: notice %d, claimed %d times, want notice %d and no claim", what, out.Notice, told, NoticeUpdate)
		}
	}
	claim := map[string]any{"v": 1, "w": ThisWire, "channel": o.Channel, "id": id}
	code, out := post(claim)
	if code != http.StatusOK || out.W == nil || *out.W != ThisWire || rv.End(out.Token) == nil || string(out.SID) != string(o.SID[:]) || told != 1 {
		t.Fatalf("the claim: %d %+v, claimed %d times", code, out, told)
	}
	if _, out := post(claim); out.Notice != used || out.Token != "" || told != 1 {
		t.Fatalf("the claim again: %+v, claimed %d times, want used", out, told)
	}
	raw, _ := base64.StdEncoding.DecodeString(id)
	if _, _, err := rv.ClaimEnd(KindShare, &Claim{W: &ThisWire, ID: raw, Channel: o.Channel}, ipB); !errors.Is(err, ErrUsedOrWrong) {
		t.Fatalf("a new claim with the id an old one sent along: %v, want used or wrong", err)
	}
}
