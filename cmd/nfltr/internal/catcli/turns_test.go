// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/send/push"
)

// crawl is a hostile sender's session: fast bytes at once, then a little more
// than what keeps a session from being a stuck one.
type crawl struct {
	net.Conn
	fast int
	done <-chan struct{}
}

func (c *crawl) Write(p []byte) (n int, err error) {
	for len(p) > 0 && err == nil {
		k := min(len(p), c.fast)
		if k == 0 {
			k = min(len(p), 1<<10)
			select {
			case <-c.done:
				return n, net.ErrClosed
			case <-time.After(inboxd.RecvQuiet / 80): //realclock: the bubble's clock
			}
		} else {
			c.fast -= k
		}
		k, err = c.Conn.Write(p[:k])
		n, p = n+k, p[k:]
	}
	return n, err
}

// hogs starts n senders at each of the links that never end: each sends a large
// file with k sessions as slowly as it may, after its fast bytes, and comes back
// at once with another when it was ended. They stop at the test's end.
func (b *grantLab) hogs(n, k, fast int, links ...push.Grant) (came *atomic.Int64, stop func()) {
	b.t.Helper()
	over := make(chan struct{})
	came = new(atomic.Int64)
	var all sync.WaitGroup
	for l, to := range links {
		for i := range n {
			all.Go(func() {
				for try := 0; ; try++ {
					src := fileOf(b.t, fmt.Sprint("hog ", l, " ", i, " ", try), 8<<20)
					var run [8]byte
					_, _ = rand.Read(run[:])
					tr, err := to.Transfer(src.Manifest, run, k)
					if err != nil {
						b.t.Error(err)
						return
					}
					came.Add(1)
					var its sync.WaitGroup
					for range k {
						its.Go(func() {
							s, err := b.open(outsider{to: to, mod: func(c net.Conn) net.Conn { return &crawl{c, fast, over} }}, tr)
							if err != nil {
								return
							}
							defer s.Close() //nolint:errcheck
							defer closeAt(over, s)()
							_, _, _ = src.Serve(s)
						})
					}
					its.Wait()
					select {
					case <-over:
						return
					case <-time.After(10 * time.Millisecond): //realclock: the bubble's clock
					}
				}
			})
		}
	}
	return came, func() { close(over); all.Wait() }
}

// closeAt closes s when over is, until the func it returns is called.
func closeAt(over <-chan struct{}, s net.Conn) func() {
	gone := make(chan struct{})
	go func() {
		select {
		case <-over:
			_ = s.Close()
		case <-gone:
		}
	}()
	return func() { close(gone) }
}

// One holder of a link who keeps all of its places, never stuck, and comes back
// at once each time, keeps nobody else out: a sender gets a place within
// RecvTurn (mutants turn-never, turn-sessions-stay).
func TestAHolderOfEveryPlaceKeepsNobodyOut(t *testing.T) {
	t.Parallel()
	for name, k := range map[string]int{"places": 1, "sessions": push.MaxSessions} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			grantTest(t, func(t *testing.T, b *grantLab) {
				_, to := b.link(nil)
				b.up()
				_, stop := b.hogs(inboxd.MaxSenders, k, 1<<20, to)
				defer stop()
				for _, held := range []time.Duration{time.Second, inboxd.RecvTurn + time.Minute} {
					time.Sleep(held) //realclock: the bubble's clock
					began := time.Now()
					for { // a person tries again while there are too many sessions
						if a, err := b.send(outsider{to: to}, fileOf(t, fmt.Sprint("small ", held), 1000)); err == nil && a.OK {
							break
						} else if a.Refused != inboxd.RefusedBusy {
							t.Fatalf("%+v, %v", a, err)
						}
						if time.Since(began) > 2*inboxd.RecvTurn {
							break
						}
						time.Sleep(20 * time.Second) //realclock: the bubble's clock
					}
					if d := time.Since(began); d > inboxd.RecvTurn+time.Minute {
						t.Errorf("a sender beside one who had every place for %v waited %v", held, d)
					}
				}
			})
		})
	}
}

// The same with every place of a bucket's inbox, which all its links share.
func TestAHolderOfABucketKeepsNobodyOut(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		_, hog := b.link(func(g *inboxd.Grant) { g.Senders = bucketAtOnce })
		_, to := b.link(nil)
		b.up()
		_, stop := b.hogs(bucketAtOnce, 1, 1<<20, hog)
		defer stop()
		time.Sleep(time.Second) //realclock: the bubble's clock
		began := time.Now()
		b.sent(outsider{to: to}, fileOf(t, "small", 1000))
		if d := time.Since(began); d > inboxd.RecvTurn+time.Minute {
			t.Errorf("it waited %v", d)
		}
	})
}

// A slow honest sender lands beside such a holder, also when the holder sent
// more than it did: when its place goes to another it comes back by itself, and
// goes on where it was.
func TestASlowSenderLandsBesideAHolderOfEveryPlace(t *testing.T) {
	t.Parallel()
	for name, fast := range map[string]int{"slower than it": 0, "faster than it": 2 << 20} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			grantTest(t, func(t *testing.T, b *grantLab) {
				_, to := b.link(nil)
				b.up()
				came, stop := b.hogs(inboxd.MaxSenders, 1, fast, to)
				defer stop()
				time.Sleep(time.Second) //realclock: the bubble's clock
				const size = 1 << 20
				var sent atomic.Int64
				var opened atomic.Int64
				began := time.Now()
				b.sent(outsider{to: to, mod: func(c net.Conn) net.Conn {
					opened.Add(1)
					return slowSender{countConn{c, &sent}}
				}}, fileOf(t, "slow", size))
				t.Logf("it took %v, in %d sessions, beside %d of the holder", time.Since(began), opened.Load(), came.Load())
				if fast > 0 && opened.Load() < 2 {
					t.Error("its place never went to another: the test shows nothing")
				}
				// what was under way at each cut goes again: less than two chunks
				if most := size + opened.Load()*(512<<10); sent.Load() > most {
					t.Errorf("%d bytes were sent of %d: more than %d", sent.Load(), size, most)
				}
				// it had a place for half of the time at least
				if d, most := time.Since(began), 3*size/(1<<10)*time.Second; d > most {
					t.Errorf("it took %v, more than %v", d, most)
				}
			})
		})
	}
}
