// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/send/share"
	"github.com/nfltr/nfltr/send/xfer"
)

// A direct send that stands still asks for a sign each 5 s, and half as often of
// an address for which the relay carries little: still before the silence is
// told as a stall. It asks nothing while its bytes move.
func TestInboxListens(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		seldom, moves bool
		want          int
	}{"an account's": {want: 12}, "no account": {seldom: true, want: 6}, "moving": {moves: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				o := &InboxSend{path: "a path"}
				ctx, stop := context.WithTimeout(t.Context(), time.Minute+time.Second)
				defer stop()
				if c.moves {
					moving := make(chan struct{})
					defer func() { <-moving }()
					go func() {
						defer close(moving)
						for ; ctx.Err() == nil; time.Sleep(time.Second) {
							o.now(&o.moved)
						}
					}()
				}
				last, asks := time.Now(), 0
				o.listen(ctx, func() bool { return c.seldom }, func(context.Context) {
					if gap := time.Since(last); gap >= share.StallAfter {
						t.Errorf("%v without an ask", gap)
					}
					last = time.Now()
					asks++
				})
				if asks != c.want {
					t.Errorf("%d asks in a minute, want %d", asks, c.want)
				}
			})
		})
	}
}

// resets is a session that counts its resets.
type resets struct {
	net.Conn
	n int
}

func (r *resets) Reset() error { r.n++; return nil }

// The end of a share ends its sessions once nothing landed for a while, and
// then the next session asks at once. One that moves stays: it found a direct
// path, and a bad line alone took the machine from the relay.
func TestInboxShareEndsItsStillSessions(t *testing.T) {
	t.Parallel()
	for still, gone := range map[time.Duration]bool{0: false, shareStill - 1: false, shareStill: true, time.Minute: true} {
		a, b := &resets{}, &resets{}
		w := &inboxWay{still: func() time.Duration { return still }}
		v := &inboxVia{open: []nf1Session{a, b}}
		w.letGo(v)
		w.letGo(v) // once
		want := 0
		if gone {
			want = 1
		}
		if a.n != want || b.n != want || w.isCut() != gone {
			t.Errorf("still for %v: %d and %d resets, asks at once %v", still, a.n, b.n, w.isCut())
		}
	}
	(&inboxWay{}).letGo(&inboxVia{}) // a send that says nothing of it
}

// A pairing that ended is said as soon as the inbox answers, also while the
// direct path neither forms nor fails; a refusal that a direct path does not
// have waits for it.
func TestInboxOverIsSaidAtOnce(t *testing.T) {
	t.Parallel()
	for word, wait := range map[string]time.Duration{InboxRevoked: directFirst, InboxExpired: directFirst, InboxNotPaired: directFirst, "relay_spent": time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			a, _, err := nf1.Mint("relay.test")
			if err != nil {
				t.Fatal(err)
			}
			e := newEnv()
			d, err := newSessionDialer(e, nfnet.Config{Relay: "relay.test", Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close() //nolint:errcheck
			w := &inboxWay{e: e, d: d, target: nfnet.Target{Kind: nfnet.AddressTarget, Address: a.Address()}, one: make(chan struct{}, 1), take: func(context.Context) error { return &xfer.Refusal{Word: word} }}
			ctx, stop := context.WithTimeout(t.Context(), time.Minute)
			defer stop()
			began := time.Now()
			_, err = w.open(ctx, false)
			if no := (*xfer.Refusal)(nil); !errors.As(err, &no) || no.Word != word || time.Since(began) != wait {
				t.Errorf("%s: %v after %v, want it after %v", word, err, time.Since(began), wait)
			}
			stop()
			e.drains.Wait()
		})
	}
}

// A share that ended between its claim and the first session at it: that is no
// session, and the inbox is asked again.
func TestInboxShareOverBeforeItsSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		e := newEnv()
		d, err := newSessionDialer(e, nfnet.Config{Relay: "relay.test", Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close() //nolint:errcheck
		asks := 0
		w := &inboxWay{e: e, d: d, target: nfnet.Target{Kind: nfnet.AddressTarget, Address: a.Address()}, one: make(chan struct{}, 1), take: func(context.Context) error {
			if asks++; asks < 3 {
				return nil // claimed, and over
			}
			return &xfer.Refusal{Word: "relay_spent"}
		}}
		ctx, stop := context.WithTimeout(t.Context(), time.Minute)
		defer stop()
		c, err := w.open(ctx, false)
		if no := (*xfer.Refusal)(nil); c != nil || !errors.As(err, &no) || asks != 3 {
			t.Errorf("%v, %v after %d asks, want the refusal after 3", c, err, asks)
		}
		stop()
		e.drains.Wait()
	})
}
