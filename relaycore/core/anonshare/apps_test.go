// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// openApp opens an app's box from source i.
func openApp(t *testing.T, r *Rendezvous, i int) Opened {
	t.Helper()
	o, err := r.OpenApp(ip(i), 0, At{}, ThisWire)
	if err != nil {
		t.Fatalf("app %d: %v", i, err)
	}
	return o
}

// Apps hold a quarter of the relay's sessions: past it an app's open is
// ErrAppsFull, claimed boxes count as open ones, a share beside them opens,
// and a box that ends gives its place back.
func TestAppsHoldAQuarter(t *testing.T) {
	t.Parallel()
	lim := testLimits
	lim.Sessions = 12
	r := NewRendezvous(lim, newClock().now)
	full := func(when string) {
		t.Helper()
		if _, err := r.OpenApp(ip(50), 0, At{}, ThisWire); !errors.Is(err, ErrAppsFull) {
			t.Fatalf("%s: a fourth app: %v, want ErrAppsFull", when, err)
		}
	}
	var last Opened
	for i := range 3 {
		last = openApp(t, r, i)
	}
	full("three open")
	rv, _, err := r.ClaimChannel(last.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	full("one claimed")
	for i := range 9 { // every other session is the shares', none refused
		if _, err := r.Open(KindShare, ip(100+i), 0); err != nil {
			t.Fatalf("share %d beside a full pool: %v", i, err)
		}
	}
	if u := r.Apps(); u.Sessions != 3 || u.Refused != (AppRefusals{Sessions: 2}) {
		t.Fatalf("Apps() = %+v", u)
	}
	ctx := context.Background()
	if err := rv.Send(ctx, Frame{FrameClose, []byte(ReasonDone)}); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := last.Mailbox.Recv(ctx); err != nil {
			break
		}
	}
	if u := r.Apps(); u.Sessions != 2 {
		t.Fatalf("after one ended: %+v", u)
	}
	openApp(t, r, 51)

	lim.AppSessions = 1
	r = NewRendezvous(lim, newClock().now)
	openApp(t, r, 0)
	full("AppSessions 1")
}

// Apps' boxes relay AppDayBytes a UTC day: the frame that does not fit ends
// its box and closes the day to apps, until the next day and not for a clock
// stepped back; shares are not counted and go on.
func TestAppsDay(t *testing.T) {
	t.Parallel()
	lim := testLimits
	lim.AppDayBytes = 3 * MaxFrame
	clk := newClock()
	r := NewRendezvous(lim, clk.now)
	pairApp := func(i int) (Mailbox, Mailbox) {
		t.Helper()
		o := openApp(t, r, i)
		rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
		if err != nil {
			t.Fatal(err)
		}
		confirm(t, o.Mailbox, rv)
		return o.Mailbox, rv
	}
	move := func(s, rv Mailbox, n int) (err error) {
		for range n {
			if err = s.Send(context.Background(), rec()); err == nil {
				_, err = rv.Recv(context.Background())
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	ps, prv := paired(t, r) // a share: neither counted nor stopped
	if err := move(ps, prv, 10); err != nil {
		t.Fatal(err)
	}
	s, rv := pairApp(1)
	if err := move(s, rv, 2); err != nil {
		t.Fatalf("within the day: %v", err)
	}
	if err := move(s, rv, 1); !errors.Is(err, ErrAppsFull) {
		t.Fatalf("past the day: %v, want ErrAppsFull", err)
	}
	if u := r.Apps(); u.Relayed > uint64(lim.AppDayBytes) || u.Refused.Bytes != 1 {
		t.Fatalf("Apps() = %+v past a day of %d", u, lim.AppDayBytes)
	}
	closed := func(when string) {
		t.Helper()
		if _, err := r.OpenApp(ip(2), 0, At{}, ThisWire); !errors.Is(err, ErrAppsFull) {
			t.Fatalf("%s: %v, want ErrAppsFull", when, err)
		}
	}
	closed("the day is used up") // though less than a frame of it is left
	clk.add(-48 * time.Hour)
	closed("a clock stepped back")
	clk.add(48 * time.Hour)
	if err := move(ps, prv, 10); err != nil {
		t.Fatalf("a share on an apps' closed day: %v", err)
	}
	clk.add(24 * time.Hour)
	s, rv = pairApp(3)
	if err := move(s, rv, 2); err != nil {
		t.Fatalf("the next day: %v", err)
	}
}

// Without a total (0, the default) apps' bytes have no day.
func TestAppsNoTotal(t *testing.T) {
	t.Parallel()
	r := NewRendezvous(testLimits, newClock().now)
	o := openApp(t, r, 1)
	rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
	if err != nil {
		t.Fatal(err)
	}
	confirm(t, o.Mailbox, rv)
	for range 50 {
		if err := o.Mailbox.Send(context.Background(), rec()); err != nil {
			t.Fatal(err)
		}
		if _, err := rv.Recv(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if u := r.Apps(); u.Relayed < 50*MaxFrame || u.Refused != (AppRefusals{}) {
		t.Fatalf("Apps() = %+v", u)
	}
}

// The label over HTTP, new and old on either side: a client that sends it is
// told ErrAppsFull past the part; one that does not (every client before it)
// opens as it did; a relay that does not know the field opens a plain share.
func TestAppsOnTheWire(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		lim := testLimits
		lim.Sessions = 4
		rv, cl := memRelay(t, lim)
		open := func(app bool) error {
			t.Helper()
			c := &Client{HTTP: cl.HTTP, Base: cl.Base, App: app}
			o, err := c.Open(t.Context(), KindShare, 0)
			if err == nil {
				t.Cleanup(func() { _ = o.Mailbox.(*HTTPMailbox).Close() })
			}
			return err
		}
		if err := open(true); err != nil {
			t.Fatal(err)
		}
		if err := open(true); err == nil || err.Error() != ErrAppsFull.Error() || !errors.Is(err, ErrBusy) {
			t.Errorf("past the part: %v, want ErrAppsFull, which is an ErrBusy", err)
		}
		if err := open(false); err != nil {
			t.Errorf("a client that sends no label: %v", err)
		}
		if u := rv.Apps(); u.Sessions != 1 {
			t.Errorf("Apps() = %+v, want one session", u)
		}
		next := cl.HTTP.Transport
		cl.HTTP = &http.Client{Transport: beforeApps{t, next}}
		if err := open(true); err != nil {
			t.Errorf("at a relay that knows no label: %v", err)
		}
		if u := rv.Apps(); u.Sessions != 1 {
			t.Errorf("Apps() = %+v at a relay that knows no label", u)
		}
	})
}

// beforeApps has the relay read an open as one before the label does: the
// field is not there.
type beforeApps struct {
	t    *testing.T
	next http.RoundTripper
}

func (b beforeApps) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil && r.Method == http.MethodPost {
		var in map[string]any
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			return nil, err
		}
		if in["app"] != true {
			b.t.Errorf("the open carries no label: %v", in)
		}
		delete(in, "app")
		body, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	}
	return b.next.RoundTrip(r)
}

// An app's box ends at its life from the claim, which the open's and the
// claim's answer say, whether it moves or not. With no life it does not end,
// quiet or not.
func TestAppsLife(t *testing.T) {
	t.Parallel()
	for _, life := range []time.Duration{time.Hour, 3 * time.Hour, 0} {
		for _, moves := range []bool{true, false} {
			t.Run(fmt.Sprintf("%v/moves=%v", life, moves), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					lim := testLimits
					lim.AppLife, lim.Cap, lim.DayBytes = life, 1<<40, 1<<40
					clk := newClock()
					r := NewRendezvous(lim, clk.now)
					o := openApp(t, r, 0)
					clk.add(30 * time.Second)
					rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
					if err != nil {
						t.Fatal(err)
					}
					confirm(t, o.Mailbox, rv)
					s := o.Mailbox.(*RelayEnd)
					defer s.Attach()()
					defer rv.Attach()()
					if sec := int64(life / time.Second); o.Life != sec || rv.claimAnswer().Life != sec {
						t.Errorf("the open says %d s and the claim %d, want %d", o.Life, rv.claimAnswer().Life, sec)
					}
					const step = 50 * time.Second
					for el := step; life == 0 && el < 30*time.Hour || el < life; el += step {
						clk.add(step)
						if moves {
							if err := s.Send(t.Context(), rec()); err != nil {
								t.Fatalf("after %v: %v", el, err)
							}
							if _, err := rv.Recv(t.Context()); err != nil {
								t.Fatalf("after %v: %v", el, err)
							}
						}
						if r.Sweep(); r.Len() != 1 {
							t.Fatalf("it ended within %v of its claim", el)
						}
					}
					if life > 0 {
						clk.add(step + time.Second)
						expiredNow(t, r, rv, "past its life")
						if n := r.Apps().Sessions; n != 0 {
							t.Errorf("%d places held after it", n)
						}
					}
				})
			})
		}
	}
}

// An app whose other side is gone is told that, not that its time is over.
func TestAppsGone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r := NewRendezvous(testLimits, clk.now)
		o := openApp(t, r, 0)
		rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
		if err != nil {
			t.Fatal(err)
		}
		confirm(t, o.Mailbox, rv)
		defer rv.Attach()()
		clk.add(Abandon + time.Second)
		r.Sweep()
		if _, err := rv.Recv(t.Context()); !errors.Is(err, ErrPeerGone) {
			t.Errorf("it reads %v", err)
		}
	})
}
