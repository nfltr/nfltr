// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
)

// TestWrongSplitJoinLeavesShareClaimable: during a change of
// code_relay_digits a receiver may split a code the wrong way and claim a
// live share that is not its own (or its own channel under another
// placement). Such a claim is ErrUsedOrWrong and spends nothing: the
// share's own claim still gets it, once (spec/CodeJoin.tla
// OnlyMatchingSpends; both directions, 2 -> 3 digits and 3 -> 2).
func TestWrongSplitJoinLeavesShareClaimable(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		share At
		wrong []At
	}{
		{"2 to 3 digits", At{3, 2}, []At{{503, 3}, {3, 3}}},
		{"3 to 2 digits", At{503, 3}, []At{{3, 2}, {503, 4}}},
		{"configured relay", At{99, 2}, []At{{99, 3}, {9, 1}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, cl := memRelay(t, Limits{Cap: 1 << 20, DayBytes: 1 << 30, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30})
				ctx := context.Background()
				cl.At = c.share
				o, err := cl.Open(ctx, KindShare, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer o.Mailbox.(*HTTPMailbox).Close()
				for _, w := range c.wrong {
					rc := &Client{HTTP: cl.HTTP, Base: cl.Base, At: w}
					if mb, _, err := rc.ClaimChannel(ctx, o.Channel); !errors.Is(err, ErrUsedOrWrong) {
						if mb != nil {
							mb.Close()
						}
						t.Fatalf("claim split as %+v of a share opened at %+v: %v, want ErrUsedOrWrong", w, c.share, err)
					}
				}
				rc := &Client{HTTP: cl.HTTP, Base: cl.Base, At: c.share}
				mb, sid, err := rc.ClaimChannel(ctx, o.Channel)
				if err != nil {
					t.Fatalf("the share's own claim after the wrong splits: %v, want it claimable", err)
				}
				defer mb.Close()
				if sid != o.SID {
					t.Fatal("the claim named another session")
				}
				if _, _, err := rc.ClaimChannel(ctx, o.Channel); !errors.Is(err, ErrUsedOrWrong) {
					t.Fatalf("a second claim: %v, want ErrUsedOrWrong (the attempt is spent)", err)
				}
			})
		})
	}
}

// TestOpenPlacementRefused: an open or claim whose placement cannot be a
// code's (a relay id that does not fit its digits, digits past six, one
// half missing, a placement on a pair) is refused as unreadable (notice
// update), before anything opens or is spent.
func TestOpenPlacementRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, cl := memRelay(t, Limits{Cap: 1 << 20, DayBytes: 1 << 30, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30})
		for _, c := range []struct{ path, body string }{
			{"/s/v1/open", `{"v":1,"w":[4,4],"relay":100,"digits":2}`},
			{"/s/v1/open", `{"v":1,"w":[4,4],"relay":3,"digits":7}`},
			{"/s/v1/open", `{"v":1,"w":[4,4],"relay":3}`},
			{"/s/v1/open", `{"v":1,"w":[4,4],"digits":2}`},
			{"/p/v1/open", `{"v":1,"w":[4,4],"relay":3,"digits":2}`},
			{"/s/v1/claim", `{"v":1,"w":[4,4],"id":"AAAAAAAAAAAAAAAAAAAAAA==","channel":5,"relay":100,"digits":2}`},
			{"/s/v1/claim", `{"v":1,"w":[4,4],"channel":5,"relay":3,"digits":2}`}, // no id
			{"/p/v1/claim", `{"v":1,"w":[4,4],"id":"AAAAAAAAAAAAAAAAAAAAAA==","sid":"AAAAAAAAAAAAAAAAAAAAAA==","relay":3,"digits":2}`},
		} {
			req, _ := http.NewRequest(http.MethodPost, cl.Base+c.path, bytes.NewBufferString(c.body))
			if strings.HasSuffix(c.path, "/claim") { // a carrier request that brings the claim
				req, _ = http.NewRequest(http.MethodGet, cl.Base+c.path, nil)
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", CarrierProto)
				req.Header.Set(ClaimHeader, base64.RawURLEncoding.EncodeToString([]byte(c.body)))
			}
			resp, err := cl.HTTP.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s %s: status %d, want 400 (unreadable request)", c.path, c.body, resp.StatusCode)
			}
		}
	})
}
