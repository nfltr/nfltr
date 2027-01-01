// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

// The share wire's version range (spec/WireVersion.tla).

// TestWirePick (NeverLacks, Highest; mutants wire-pick-max, wire-pick-low):
// the highest version both ranges hold, none when they miss.
func TestWirePick(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a, b Wire
		v    byte
		ok   bool
	}{
		{Wire{4, 4}, Wire{4, 4}, 4, true},
		{Wire{4, 5}, Wire{4, 4}, 4, true},
		{Wire{4, 4}, Wire{4, 5}, 4, true},
		{Wire{4, 5}, Wire{4, 5}, 5, true},
		{Wire{4, 6}, Wire{5, 7}, 6, true},
		{Wire{5, 5}, Wire{4, 4}, 0, false},
		{Wire{4, 4}, Wire{5, 6}, 0, false},
	} {
		if v, ok := pickWire(c.a, c.b); v != c.v || ok != c.ok {
			t.Errorf("pick %v %v: %d %v, want %d %v", c.a, c.b, v, ok, c.v, c.ok)
		}
	}
	if ThisWire != (Wire{4, 4}) || MinWire != int(wireVersion) || MaxWire != int(wireVersion) {
		t.Fatalf("this build speaks %v, want [4, 4] (wire version %d)", ThisWire, wireVersion)
	}
}

// wireShare opens a share with an opener of range ow and claims it with a
// claimer of range cw over the HTTP relay; both run the handshake when the
// claim is taken. It returns the claim's error and the opener's.
func wireShare(t *testing.T, rv *Rendezvous, cl *Client, ow, cw Wire) (claimErr, openErr error) {
	t.Helper()
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ocl := &Client{HTTP: cl.HTTP, Base: cl.Base, Dial: cl.Dial, Wire: ow}
	o, err := ocl.Open(ctx, KindShare, 0)
	if err != nil {
		t.Fatal(err)
	}
	smb := o.Mailbox.(*HTTPMailbox)
	defer smb.Close()
	code, pw, _ := NewCode(numberOf(o))
	sd := NewSender(Secret{KindShare, o.SID, pw, FormWords}, time.Now(), nil)
	sd.wire = ow // the range the opener told the relay is the one in its CI
	sch := make(chan res, 1)
	go func() { c, err := sd.Exchange(ctx, smb); sch <- res{c, err} }()
	_, rpw, _ := ParseCode(code)
	ch := o.Channel
	ccl := &Client{HTTP: cl.HTTP, Base: cl.Base, Dial: cl.Dial, Wire: cw}
	rmb, sid, err := ccl.ClaimChannel(ctx, ch)
	if err != nil {
		select {
		case s := <-sch:
			return err, s.err
		case <-afterIn(2 * time.Second): // the opener still waits: the code stays claimable
			if rv.Len() != 1 {
				t.Fatalf("%d sessions after a refused claim, want the opener's still open", rv.Len())
			}
			return err, nil
		}
	}
	defer rmb.Close()
	if rmb.OpenerWire() != ow.orThis() {
		t.Fatalf("the claim answered the opener's range %v, want %v", rmb.OpenerWire(), ow.orThis())
	}
	rc, err := ReceiveSession(ctx, rmb, Secret{KindShare, sid, rpw, FormWords}, nil)
	s := <-sch
	if err == nil {
		_ = rc.Close(ctx, ReasonDone)
	}
	if s.err == nil {
		_ = s.c.Close(ctx, ReasonDone)
	}
	if err != nil || s.err != nil {
		t.Fatalf("handshake %v with %v: receiver %v, sender %v", ow, cw, err, s.err)
	}
	return nil, nil
}

// TestWireRangesAgree (WitnessMixed): a later build of range [4, 5] and
// this one share on version 4, whichever opens.
func TestWireRangesAgree(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl, _ := carrierRelay(t, DefaultLimits)
		for _, c := range [][2]Wire{{{}, {}}, {{4, 5}, {}}, {{}, {4, 5}}, {{3, 4}, {4, 10}}} {
			if cerr, oerr := wireShare(t, rv, cl, c[0], c[1]); cerr != nil || oerr != nil {
				t.Fatalf("%v with %v: claim %v, opener %v", c[0], c[1], cerr, oerr)
			}
		}
	})
}

// TestWireClaimerOlder (UpdateOnOlder, MismatchNoClaim; mutants
// wire-claim-first, wire-wrong-side): a claimer older than the opener is
// told to update before the claim; the code stays claimable and a
// claimer of a meeting range takes it.
func TestWireClaimerOlder(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl := memRelay(t, DefaultLimits)
		ctx := context.Background()
		o, err := (&Client{HTTP: cl.HTTP, Base: cl.Base, Wire: Wire{5, 5}}).Open(ctx, KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Mailbox.(*HTTPMailbox).Close()
		if _, _, err := cl.ClaimChannel(ctx, o.Channel); !errors.Is(err, ErrUpdate) || !strings.Contains(err.Error(), "update the app") {
			t.Fatalf("an older claimer: %v, want ErrUpdate naming the update", err)
		}
		if rv.Len() != 1 {
			t.Fatalf("%d sessions after the refused claim, want the share still open", rv.Len())
		}
		mb, _, err := (&Client{HTTP: cl.HTTP, Base: cl.Base, Wire: Wire{4, 5}}).ClaimChannel(ctx, o.Channel)
		if err != nil {
			t.Fatalf("the updated claimer on the same code: %v, want the claim", err)
		}
		mb.Close()
	})
}

// TestWireOpenerOlder (UpdateOnOlder; mutant wire-free-at-once): a
// claimer newer than the opener is told the other side must update; the
// opener's handshake ends with update-required, never the generic version
// failure or a lost relay, also when its carrier attaches only after the
// refused claim.
func TestWireOpenerOlder(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl, _ := carrierRelay(t, DefaultLimits)
		cerr, oerr := wireShare(t, rv, cl, Wire{}, Wire{5, 6})
		if !errors.Is(cerr, ErrPeerUpdate) || !strings.Contains(cerr.Error(), "ask them to update") {
			t.Fatalf("the newer claimer: %v, want ErrPeerUpdate naming the other side's update", cerr)
		}
		if !errors.Is(oerr, ErrUpdate) {
			t.Fatalf("the older opener: %v, want ErrUpdate", oerr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		o, err := cl.Open(ctx, KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		smb := o.Mailbox.(*HTTPMailbox) // no carrier yet: the handshake dials it
		defer smb.Close()
		if _, _, err := (&Client{HTTP: cl.HTTP, Base: cl.Base, Wire: Wire{5, 6}}).ClaimChannel(ctx, o.Channel); !errors.Is(err, ErrPeerUpdate) {
			t.Fatalf("the newer claimer: %v, want ErrPeerUpdate", err)
		}
		_, pw, _ := NewCode(numberOf(o))
		if _, err := NewSender(Secret{KindShare, o.SID, pw, FormWords}, time.Now(), nil).Exchange(ctx, smb); !errors.Is(err, ErrUpdate) {
			t.Fatalf("the older opener whose carrier came later: %v, want ErrUpdate", err)
		}
		if _, _, err := cl.ClaimChannel(ctx, o.Channel); !errors.Is(err, ErrUsedOrWrong) {
			t.Fatalf("a claim after the older opener was told: %v, want the code refused", err)
		}
	})
}

// TestWireRelayMin (NeverLacks; mutant wire-no-min): a relay's MinWire
// above an app's range refuses its open and its claim with ErrUpdate
// before anything opens or is claimed; the client's MinWire (the relay
// list's min_app_wire) refuses before any request.
func TestWireRelayMin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl := memRelay(t, DefaultLimits)
		rv.MinWire = 5
		ctx := context.Background()
		if _, err := cl.Open(ctx, KindShare, 0); !errors.Is(err, ErrUpdate) {
			t.Fatalf("open below the relay's minimum: %v, want ErrUpdate", err)
		}
		if rv.Len() != 0 {
			t.Fatal("a refused open opened a session")
		}
		o, err := (&Client{HTTP: cl.HTTP, Base: cl.Base, Wire: Wire{4, 5}}).Open(ctx, KindShare, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Mailbox.(*HTTPMailbox).Close()
		if _, _, err := cl.ClaimChannel(ctx, o.Channel); !errors.Is(err, ErrUpdate) {
			t.Fatalf("claim below the relay's minimum: %v, want ErrUpdate", err)
		}
		if rv.Len() != 1 {
			t.Fatal("a claim below the minimum touched the share")
		}
		none := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("a request was made under the list's min_app_wire")
			return nil, errors.New("no relay here")
		}}
		off := &Client{HTTP: &http.Client{Transport: none}, Base: "http://127.0.0.1:1", MinWire: 5} // no request may be made
		if _, err := off.Open(ctx, KindShare, 0); !errors.Is(err, ErrUpdate) {
			t.Fatalf("open under the list's min_app_wire: %v, want ErrUpdate before any request", err)
		}
		if _, _, err := off.ClaimChannel(ctx, 1); !errors.Is(err, ErrUpdate) {
			t.Fatalf("claim under the list's min_app_wire: %v, want ErrUpdate before any request", err)
		}
	})
}

// TestWireRequestRefused: a range the relay cannot read is refused with
// notice update, an absent one too (the range is required).
func TestWireRequestRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rv, cl := memRelay(t, DefaultLimits)
		for _, w := range []string{`[4,3]`, `[0,3]`, `[3,256]`, `"3"`, `[3]`} {
			req, _ := http.NewRequest(http.MethodPost, cl.url(KindShare, "open"), strings.NewReader(`{"v":1,"w":`+w+`}`))
			resp, err := cl.HTTP.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got := statusErr(resp)
			resp.Body.Close()
			if !errors.Is(got, ErrUpdate) {
				t.Errorf("open w %s: %v, want the update notice", w, got)
			}
		}
		if rv.Len() != 0 {
			t.Fatal("a refused open opened a session")
		}
		for _, op := range []string{"open", "claim"} {
			req, _ := http.NewRequest(http.MethodPost, cl.url(KindShare, op), strings.NewReader(`{"v":1,"channel":1}`))
			if op == "claim" {
				req, _ = carrierRequest(t.Context(), cl, KindShare, op+claimMark+base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"id":"AAAAAAAAAAAAAAAAAAAAAA==","channel":1}`)))
			}
			resp, err := cl.HTTP.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got := statusErr(resp)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || !errors.Is(got, ErrUpdate) {
				t.Errorf("%s without a range: %d %v, want 400 with the update notice", op, resp.StatusCode, got)
			}
		}
		if rv.Len() != 0 {
			t.Fatal("an open without a range opened a session")
		}
	})
}

// TestWireNotices: notice 18 is ErrPeerUpdate both ways.
func TestWireNotices(t *testing.T) {
	t.Parallel()
	if n, _ := noticeOf(ErrPeerUpdate); n != NoticePeerUpdate || !errors.Is(errOf(NoticePeerUpdate, ""), ErrPeerUpdate) || NoticePeerUpdate != 18 {
		t.Fatal("notice 18 does not round-trip ErrPeerUpdate")
	}
}
