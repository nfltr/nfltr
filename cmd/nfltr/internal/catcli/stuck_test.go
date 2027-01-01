// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package catcli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/inboxd"
	"github.com/nfltr/nfltr/send/push"
	"github.com/nfltr/nfltr/send/xfer"
)

// stuck is a sender's session that stops, its connection alive: its writes
// after left bytes (-1: none does), or with deaf its reads, once its last frame
// is on its way; trickle is the time between the bytes that still come (0:
// none).
type stuck struct {
	net.Conn
	left    int
	trickle time.Duration
	deaf    bool
	last    atomic.Bool // the last frame goes out
	mu      sync.Mutex
	done    chan struct{}
	once    sync.Once
}

func (c *stuck) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.left < 0 || len(p) <= c.left {
		if c.left >= 0 {
			c.left -= len(p)
		}
		if c.deaf && bytes.HasSuffix(p, []byte{'Z', 0, 0, 0, 0}) {
			c.last.Store(true)
			time.Sleep(3 * readFor) //realclock: the bubble's clock
		}
		return c.Conn.Write(p)
	}
	c.left = 0
	for n := range p {
		if c.trickle == 0 {
			<-c.done
			return n, net.ErrClosed
		}
		select {
		case <-c.done:
			return n, net.ErrClosed
		case <-time.After(c.trickle): //realclock: the bubble's clock
		}
		if _, err := c.Conn.Write(p[n : n+1]); err != nil {
			return n, err
		}
	}
	return len(p), nil
}

func (c *stuck) Read(p []byte) (int, error) {
	for c.deaf {
		if c.last.Load() {
			<-c.done
			return 0, net.ErrClosed
		}
		_ = c.Conn.SetReadDeadline(time.Now().Add(readFor))
		if n, err := c.Conn.Read(p); n > 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			return n, err
		}
	}
	return c.Conn.Read(p)
}

// readFor is how long a read of a sender that will be deaf waits at once.
const readFor = 10 * time.Millisecond

// gone is whether the inbox ended the session. One that has a word for the
// sender still waits for it to be read.
func (c *stuck) gone() bool {
	_ = c.Conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	n, err := io.Copy(io.Discard, c.Conn)
	return n == 0 && !errors.Is(err, os.ErrDeadlineExceeded)
}

func (c *stuck) Close() error { c.once.Do(func() { close(c.done) }); return c.Conn.Close() }

// stuckFor is how long a sender that stopped may keep its place: the quiet
// time, and the receive's wait for another session of the transfer.
const stuckFor = inboxd.RecvQuiet + time.Minute

// stops starts a transfer of src that stops as c says, and waits until it did.
// It ends at the lab's end.
func (b *grantLab) stops(to push.Grant, src *xfer.Source, c *stuck) {
	b.t.Helper()
	c.done = make(chan struct{})
	b.t.Cleanup(func() { _ = c.Close() })
	var run [8]byte
	_, _ = rand.Read(run[:])
	tr, err := to.Transfer(src.Manifest, run, 1)
	if err != nil {
		b.t.Fatal(err)
	}
	left := c.left
	c.left = -1 // the first words go
	s, err := b.open(outsider{to: to, mod: func(n net.Conn) net.Conn { c.Conn = n; return c }}, tr)
	if err != nil {
		b.t.Fatal(err)
	}
	c.left = left
	go func() { _, _, _ = src.Serve(s) }()
	time.Sleep(time.Second) //realclock: the bubble's clock
}

// A sender that opens the inbox and stops keeps nobody else out, and its place
// is given back in a bounded time, wherever it stopped: before its offer, in
// the middle of a file, a byte at a time, or before it read the last answer
// (mutants recv-quiet-for-ever, recv-trickle-counts, recv-deaf-for-ever).
func TestAStuckSenderGivesItsPlaceBack(t *testing.T) {
	t.Parallel()
	for name, how := range map[string]func() *stuck{
		"before its offer": func() *stuck { return &stuck{} },
		"in a file":        func() *stuck { return &stuck{left: 1 << 20} },
		"a byte at a time": func() *stuck { return &stuck{left: 1 << 20, trickle: 20 * time.Second} },
		"at the answer":    func() *stuck { return &stuck{left: -1, deaf: true} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			grantTest(t, func(t *testing.T, b *grantLab) {
				// one place: a stuck transfer's is the grant's only one
				_, to := b.link(func(g *inboxd.Grant) { g.Senders = 1 })
				pub, key, _ := ed25519.GenerateKey(nil)
				_, phone := b.device(pub, nil)
				phone.Device = key
				b.up()
				c := how()
				b.stops(to, fileOf(t, "stuck", 2<<20), c)

				began := time.Now()
				b.sent(outsider{to: phone}, fileOf(t, "phone", 1000))
				if d := time.Since(began); d > time.Second {
					t.Errorf("the paired phone waited %v", d)
				}
				time.Sleep(stuckFor) //realclock: the bubble's clock
				if !c.gone() {
					t.Errorf("the stuck sender's session is open after %v", stuckFor)
				}
				b.sent(outsider{to: to}, fileOf(t, "other", 1000))
			})
		})
	}
}

// Eight senders that stop before their offer hold every place of a bucket's
// inbox, for no longer than the quiet time.
func TestStuckSendersGiveTheBucketBack(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		pub, key, _ := ed25519.GenerateKey(nil)
		_, phone := b.device(pub, nil)
		phone.Device = key
		var to []push.Grant
		for range bucketAtOnce {
			_, l := b.link(nil)
			to = append(to, l)
		}
		b.up()
		for _, l := range to {
			b.stops(l, fileOf(t, "stuck", 1000), &stuck{})
		}
		time.Sleep(stuckFor) //realclock: the bubble's clock
		began := time.Now()
		b.sent(outsider{to: phone}, fileOf(t, "phone", 1000))
		if d := time.Since(began); d > time.Second { // else a stuck one had its place until it was another's turn
			t.Errorf("it waited %v", d)
		}
	})
}

// A sender that starts again after it stopped before its offer is served at
// once: the run before is over, however quiet its session (mutant
// rerun-waits-for-the-offer).
func TestARerunOverASessionWithoutAnOffer(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		_, to := b.link(nil)
		b.up()
		src := fileOf(t, "a", 1000)
		b.stops(to, src, &stuck{})
		began := time.Now()
		b.sent(outsider{to: to}, src)
		if d := time.Since(began); d > time.Second {
			t.Errorf("the run after it waited %v", d)
		}
	})
}

// A slow sender that goes on is not a stuck one: more than a chunk in each
// quiet time, for many of them.
func TestASlowSenderLands(t *testing.T) {
	t.Parallel()
	grantTest(t, func(t *testing.T, b *grantLab) {
		_, to := b.link(nil)
		b.up()
		began := time.Now()
		b.sent(outsider{to: to, mod: func(c net.Conn) net.Conn { return slowSender{c} }}, fileOf(t, "a", 1<<20))
		if d := time.Since(began); d < 3*inboxd.RecvQuiet {
			t.Errorf("it took %v: no slow sender", d)
		}
	})
}

// slowSender writes 1 KiB a second.
type slowSender struct{ net.Conn }

func (c slowSender) Write(p []byte) (n int, err error) {
	for len(p) > 0 && err == nil {
		k := min(len(p), 1<<10)
		time.Sleep(time.Duration(k) * time.Second >> 10) //realclock: the bubble's clock
		k, err = c.Conn.Write(p[:k])
		n, p = n+k, p[k:]
	}
	return n, err
}
