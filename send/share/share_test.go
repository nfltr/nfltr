// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/spf13/viper"
)

// nf1Host is the sim nf1 relay's name, as addresses name it.
const nf1Host = "relay.test"

var settings sync.Once

// lab is a share's two parties on one simulated network: the share
// relay's box (anonrelaytest) and the nf1 relay (relaycoretest), each
// party's relay connections throttled by rate[k] (bytes a second the
// party reads; 0: unthrottled) and cut once, at cutAt[k] bytes read.
type lab struct {
	n     *memnettest.Net
	box   *anonrelaytest.Relay
	nf1   *relaycoretest.Relay
	rate  [2]atomic.Int64
	read  [2]atomic.Int64
	cutAt [2]atomic.Int64
}

const (
	pSend = 0
	pRecv = 1
	kiB   = 1 << 10
)

func newLab(t *testing.T) *lab {
	settings.Do(func() { // never undone: every test here sets the same
		viper.Set("nf1.enabled", true)
		viper.Set("nf1.hosts", []string{nf1Host})
		viper.Set("nf1.anon.enabled", true)
		viper.Set("nf1.anon.leg_bytes", 1<<40)
		viper.Set("nf1.anon.leg_time", 24*time.Hour)
		viper.Set("nf1.anon.bucket_bytes", 1<<40)
		viper.Set("nf1.anon.bucket_rate", 1e12)
	})
	l := &lab{n: memnettest.NewNet(1)}
	l.box = anonrelaytest.NewSim(t, l.n, "share.sim", anonshare.Limits{Cap: 1 << 30, DayBytes: 1 << 30, PerHour: 100, Channels: 9, Sources: 9, Sessions: 9, Queued: 1 << 30}, nil)
	l.box.RV.NF1Hosts = []string{nf1Host}
	l.nf1 = relaycoretest.NewSim(t, l.n, "10.0.0.1")
	return l
}

// dial is party k's dial to the nf1 relay: throttled and cut per k.
func (l *lab) dial(k int) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		c, err := l.n.Dial(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return &slow{Conn: c, l: l, k: k}, nil
	}
}

// slow is a party's relay connection: its reads at the leg's rate.
type slow struct {
	net.Conn
	l *lab
	k int
}

func (c *slow) Read(p []byte) (int, error) {
	r := c.l.rate[c.k].Load()
	if r == 0 {
		return c.Conn.Read(p)
	}
	p = p[:min(len(p), kiB)]
	n, err := c.Conn.Read(p)
	sleepIn(time.Duration(n) * time.Second / time.Duration(r))
	if at := c.l.cutAt[c.k].Load(); c.l.read[c.k].Add(int64(n)) >= at && at > 0 && c.l.cutAt[c.k].CompareAndSwap(at, 0) {
		_ = c.Conn.Close() // the connection breaks (a NAT rebinding, a Wi-Fi hop)
	}
	return n, err
}

func (l *lab) client() *anonshare.Client {
	return &anonshare.Client{Base: l.box.URL, Dial: anonshare.DialUpgrade, HTTP: l.n.HTTPClient()}
}

// shared is a share after the exchange: the sender's listener on its
// bound address, the receiver's target and both box sessions.
type shared struct {
	ln     *nfnet.Listener
	target nfnet.Target
	ss, rs *anonshare.Session
	l      *lab
}

// share runs the exchange: the sender opens a box, mints and serves an
// address bound to it; the receiver claims with the code and gets the
// address.
func (l *lab) share(t *testing.T, ctx context.Context) *shared {
	t.Helper()
	o, err := l.client().Open(ctx, anonshare.KindShare, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	code, pw, err := anonshare.NewCode(strconv.Itoa(o.Channel) + "99")
	if err != nil {
		t.Fatal(err)
	}
	smb := o.Mailbox.(*anonshare.HTTPMailbox)
	t.Cleanup(func() { _ = smb.Close() })
	a, _, err := nf1.Mint(nf1Host)
	if err != nil {
		t.Fatal(err)
	}
	sctx := agenttest.WithDialRelay(ctx, l.dial(pSend))
	cfg := nfnet.Config{Relay: nf1Host, AgentRelay: l.nf1.GRPC, Plaintext: true, Agent: "send-share"}
	ln, err := nfnet.Listen(sctx, cfg, "send", nfnet.ListenOptions{Address: a, Share: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	type res struct {
		s   *anonshare.Session
		err error
	}
	sch := make(chan res, 1)
	go func() {
		s, err := Offer(ctx, anonshare.NewSender(anonshare.Secret{Kind: anonshare.KindShare, SID: o.SID, Password: pw, Form: anonshare.FormWords}, time.Now(), nil), smb, a)
		sch <- res{s, err}
	}()
	num, rpw, err := anonshare.ParseCode(code)
	if err != nil {
		t.Fatal(err)
	}
	rmb, sid, err := l.client().ClaimChannel(ctx, channelOf(num))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rmb.Close() })
	rs, tg, err := Claim(ctx, rmb, anonshare.Secret{Kind: anonshare.KindShare, SID: sid, Password: rpw, Form: anonshare.FormWords}, nf1Host)
	if err != nil {
		t.Fatal(err)
	}
	sr := <-sch
	if sr.err != nil {
		t.Fatal(sr.err)
	}
	if tg.Address != a.Address() {
		t.Fatal("the receiver got another address than the sender minted")
	}
	return &shared{ln: ln, target: tg, ss: sr.s, rs: rs, l: l}
}

// pair is one nf1 session of the share's address, both ends under the
// share's end bounds.
func (sh *shared) pair(t *testing.T, ctx context.Context) (s, r net.Conn) {
	t.Helper()
	d, err := nfnet.NewDialer(nfnet.Config{Relay: nf1Host, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return sh.l.dial(pRecv)(ctx, "tcp", sh.l.nf1.Proxy)
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	acc := make(chan net.Conn, 1)
	go func() {
		c, err := sh.ln.Accept()
		if err != nil {
			close(acc)
			return
		}
		acc <- c
	}()
	rc, err := d.DialTarget(ctx, sh.target, nfnet.DialOptions{Direct: nfnet.DirectOff})
	if err != nil {
		t.Fatal(err)
	}
	sc, ok := <-acc
	if !ok {
		t.Fatal("the sender accepted no session")
	}
	s, r = Watch(sc), Watch(rc)
	t.Cleanup(func() { _ = s.Close(); _ = r.Close() })
	return s, r
}

// TestShareExchange: a code's exchange delivers the sender's address,
// bound to its box, and a session of it carries bytes both ways relayed
// with no account behind it.
func TestShareExchange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		l := newLab(t)
		sh := l.share(t, ctx)
		s, r := sh.pair(t, ctx)
		go func() { _, _ = s.Write([]byte("hello")) }()
		b := make([]byte, 5)
		if _, err := io.ReadFull(r, b); err != nil || string(b) != "hello" {
			t.Fatalf("read %q, %v", b, err)
		}
	})
}

// The ShareDuplex conformance tests (relaycore/spec/README.md ShareDuplex
// findings 1-4) on the share's nf1 end: a record is a 64 KiB write.
const record = 64 << 10

func pump(c net.Conn, recs int) error {
	b := make([]byte, record)
	for range recs {
		if _, err := c.Write(b); err != nil {
			return err
		}
	}
	return nil
}

func drain(c net.Conn, got *atomic.Int64) error {
	b := make([]byte, record)
	for {
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		got.Add(1)
	}
}

// recs is enough records to fill every buffer on the way, so a write
// waits on the peer and AckWait is armed.
const recs = 24

// TestShareDuplexBreakLateInSlowRecord: the receiver's leg moves 1 KiB/s
// and its relay connection breaks 60 KiB into the first record; the
// share's sessions then resume on a new session of the same address (the
// address lives until the verdict), so the moving transfer ends complete,
// never by a bound (ShareDuplex finding 1: a break restarts nothing it
// should not, and counts no progress twice).
func TestShareDuplexBreakLateInSlowRecord(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		l := newLab(t)
		sh := l.share(t, ctx)
		l.rate[pRecv].Store(kiB)
		s, r := sh.pair(t, ctx)
		l.cutAt[pRecv].Store(l.read[pRecv].Load() + 60*kiB)
		var got atomic.Int64
		rdone := make(chan error, 1)
		go func() { rdone <- drain(r, &got) }()
		sdone := make(chan error, 1)
		go func() { sdone <- pump(s, recs) }()
		// The break ends the session at both ends (the sender's writes may
		// all be taken first, by the relay's buffers): never by a bound.
		rerr := <-rdone
		_ = s.Close()
		serr := <-sdone
		t.Logf("first session ended at record %d, read %d: %v / %v", got.Load(), l.read[pRecv].Load(), rerr, serr)
		for _, err := range []error{rerr, serr} {
			if errors.Is(err, ErrNoProgress) {
				t.Fatalf("a moving share ended by its bound after a break: %v (ShareDuplex finding 1)", err)
			}
		}
		// The resume: a new session of the same address, at full speed.
		l.rate[pRecv].Store(0)
		s2, r2 := sh.pair(t, ctx)
		var got2 atomic.Int64
		go func() { _ = drain(r2, &got2) }()
		if err := pump(s2, recs); err != nil {
			t.Fatalf("the resumed session: %v", err)
		}
		for got2.Load() < recs {
			sleepIn(time.Second)
		}
	})
}

// TestShareDuplexSlowRecordBothWays: both parties write at once, each
// leg at 1 KiB/s, so a 64 KiB record takes longer than AckWait to cross;
// the share must go on (ShareDuplex finding 2: progress is counted per
// TLS record, at most 16 KiB, not per record whole).
func TestShareDuplexSlowRecordBothWays(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		l := newLab(t)
		sh := l.share(t, ctx)
		s, r := sh.pair(t, ctx)
		l.rate[pSend].Store(kiB)
		l.rate[pRecv].Store(kiB)
		start := time.Now()
		var sgot, rgot atomic.Int64
		ended := make(chan error, 4)
		go func() { ended <- drain(s, &sgot) }()
		go func() { ended <- drain(r, &rgot) }()
		go func() { ended <- pump(s, recs) }()
		go func() { ended <- pump(r, recs) }()
		for sgot.Load() < 2 || rgot.Load() < 2 { // two records each way at the slow rate
			select {
			case err := <-ended:
				if err != nil {
					t.Fatalf("a two-way share at 1 KiB/s a leg ended after %v (records %d and %d): %v (ShareDuplex finding 2)", time.Since(start), sgot.Load(), rgot.Load(), err)
				}
			case <-afterIn(time.Second):
			}
		}
		l.rate[pSend].Store(0)
		l.rate[pRecv].Store(0)
		for sgot.Load() < recs || rgot.Load() < recs {
			sleepIn(time.Second)
		}
	})
}

// endsWithin runs f and reports whether it ended within EndBound plus a
// quiet wait of now (the share's last progress).
func endsWithin(t *testing.T, f func() error) (bool, error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return true, err
	case <-afterIn(EndBound + QuietWait):
		return false, nil
	}
}

// TestShareDuplexPingOnlySenderEnds: after the exchange the sender's app
// writes nothing while its session stays up (its transport keeps the
// session alive); the receiver waits in a read. It must end within
// EndBound (ShareDuplex finding 3: only new data is progress).
func TestShareDuplexPingOnlySenderEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Hour)
		defer cancel()
		l := newLab(t)
		sh := l.share(t, ctx)
		s, r := sh.pair(t, ctx)
		go func() { _, _ = s.Read(make([]byte, 1)) }() // the sender's app waits for an answer that never comes
		ended, err := endsWithin(t, func() error { _, err := r.Read(make([]byte, 1)); return err })
		if !ended {
			t.Fatalf("the receiver of a sender sending nothing did not end within EndBound (%v): ShareDuplex finding 3", EndBound)
		}
		if !errors.Is(err, ErrNoProgress) {
			t.Fatalf("receiver ended with %v, want ErrNoProgress", err)
		}
	})
}

// TestShareDuplexSilentPeerEndsSender: the sender wrote a record and
// waits in a read for the answer; the receiver stays attached but its app
// never reads. The sender must end within EndBound (ShareDuplex finding
// 4: both sides run the bounds, a side waiting to read too).
func TestShareDuplexSilentPeerEndsSender(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Hour)
		defer cancel()
		l := newLab(t)
		sh := l.share(t, ctx)
		s, _ := sh.pair(t, ctx)
		if _, err := s.Write(make([]byte, kiB)); err != nil {
			t.Fatal(err)
		}
		ended, err := endsWithin(t, func() error { _, err := s.Read(make([]byte, 1)); return err })
		if !ended {
			t.Fatalf("a sender with unread bytes and a silent attached peer did not end within EndBound (%v): ShareDuplex finding 4", EndBound)
		}
		if !errors.Is(err, ErrNoProgress) {
			t.Fatalf("sender ended with %v, want ErrNoProgress", err)
		}
	})
}

// channelOf is the channel of a test code's number (relay suffix 99).
func channelOf(num string) int {
	_, ch, _ := relaylist.Split(num, 2)
	return ch
}

// sleepIn is time.Sleep on the clock of the synctest bubble it runs in.
func sleepIn(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// afterIn is time.After on the clock of the synctest bubble it runs in.
func afterIn(d time.Duration) <-chan struct{} {
	c := make(chan struct{})
	time.AfterFunc(d, func() { close(c) })
	return c
}
