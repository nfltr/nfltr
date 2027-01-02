// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The carrier stress (make stress-carriers, on a starved Linux VM): QUIC
// takeovers with raw frames, and forced carrier breaks under the Conn,
// each counted; any frame lost, duplicated or reordered, or a transfer
// that hangs, fails. Not run without its counts.

// stressLimits: the relay's budgets out of the way of the stress's many
// shares from two sources.
var stressLimits = Limits{Cap: 1 << 40, DayBytes: 1 << 50, PerHour: 1 << 30, Channels: 999_999, Sources: 1000,
	Sessions: 1 << 20, Queued: 1 << 36, Stalled: 1 << 20}

// stressN is the count env names; the test is skipped without one.
func stressN(t *testing.T, env string) int {
	n, _ := strconv.Atoi(os.Getenv(env))
	if n <= 0 {
		t.Skipf("not run: %s=<count> (make stress-carriers)", env)
	}
	return n
}

// stressPar is how many shares run at once (ANONSHARE_STRESS_PAR, 16).
func stressPar() int {
	if n, _ := strconv.Atoi(os.Getenv("ANONSHARE_STRESS_PAR")); n > 0 {
		return n
	}
	return 16
}

// stressTally counts a stress's outcomes.
type stressTally struct {
	done, lost, hung, other atomic.Int64
	broke                   atomic.Int64 // failed shares with a carrier break
	mu                      sync.Mutex
	first                   []string
	slowest                 time.Duration
}

// took records a share's time (the slowest is logged: a share that
// waited out a bound and went on is near a hang).
func (s *stressTally) took(d time.Duration) {
	s.mu.Lock()
	s.slowest = max(s.slowest, d)
	s.mu.Unlock()
}

func (s *stressTally) fail(err error) {
	if errors.Is(err, errStressBroke) {
		s.broke.Add(1)
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		s.hung.Add(1)
	case errors.Is(err, errStressLost):
		s.lost.Add(1)
	default:
		s.other.Add(1)
	}
	s.mu.Lock()
	if len(s.first) < 5 {
		s.first = append(s.first, err.Error())
	}
	s.mu.Unlock()
}

func (s *stressTally) check(t *testing.T, what string) {
	t.Logf("%s: %d done, %d lost, %d hung, %d other (%d of them after a carrier break) %q; the slowest share %v", what, s.done.Load(), s.lost.Load(), s.hung.Load(), s.other.Load(), s.broke.Load(), s.first, s.slowest.Round(time.Millisecond))
	if s.lost.Load()+s.hung.Load()+s.other.Load() > 0 {
		t.Errorf("%s: %d lost, %d hung, %d other; want none (%q)", what, s.lost.Load(), s.hung.Load(), s.other.Load(), s.first)
	}
}

// stressWait bounds a share of the stress: past it, it hung.
var stressWait = func() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("ANONSHARE_STRESS_WAIT")); err == nil {
		return d
	}
	return 3 * time.Minute
}()

// stressPing is the relay's ping period in the takeover stress
// (ANONSHARE_STRESS_PING, 2s): a carrier silent for 3 pings breaks, and a
// break loses the raw frames in it (HTTPMailbox: the Conn resends, these
// raw frames have no Conn), so the bound must outlast the starved host's
// stalls or the stress tests breaks, not takeovers (2026-12-12:
// 200 ms, a 600 ms bound, lost frames only on shares whose carrier broke;
// TestStressBreaks covers breaks under the Conn).
func stressPing() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("ANONSHARE_STRESS_PING")); err == nil && d > 0 {
		return d
	}
	return 2 * time.Second
}

var errStressLost = errors.New("a frame lost, duplicated or reordered")

// errStressBroke marks a failed share whose carriers broke (not only drained).
var errStressBroke = errors.New("after a break")

// TestStressTakeovers: ANONSHARE_STRESS_TAKEOVERS QUIC takeovers of the
// HTTPS stream (TCP wins each race: the relay drops a session's first QUIC
// packets), two a share, raw numbered RECs both ways across them: each
// arrives once, in order, and every share ends on QUIC (CarrierDrain.tla
// Kept).
func TestStressTakeovers(t *testing.T) {
	t.Parallel()
	want := stressN(t, "ANONSHARE_STRESS_TAKEOVERS")
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelayWrap(t, true, "127.0.0.1:443", func(pc net.PacketConn) net.PacketConn {
			return &dropFirst{PacketConn: pc, n: 2, seen: map[string]int{}}
		})
		qr.rv = NewRendezvous(stressLimits, nil) // before any request
		qr.rv.Drain = true                       // the takeover stress
		qr.rv.tune = qr.tn
		qr.tn.ping = stressPing()
		slog := stressLogOn(t, qr.tn)
		var tally stressTally
		var takeovers, raced atomic.Int64
		sem := make(chan struct{}, stressPar())
		var wg sync.WaitGroup
		for i := 0; takeovers.Load() < int64(want) && i < 2*want; i++ { // each share two takeovers, until want
			sem <- struct{}{}
			wg.Go(func() {
				defer func() { <-sem }()
				t0 := time.Now()
				n, err := stressTakeover(qr.cl, slog)
				tally.took(time.Since(t0))
				takeovers.Add(int64(n))
				switch {
				case errors.Is(err, errNoRace):
					raced.Add(1)
				case err != nil:
					tally.fail(err)
				default:
					tally.done.Add(1)
				}
			})
		}
		wg.Wait()
		t.Logf("takeovers: %d (want %d); %d shares where QUIC won the race (no takeover)", takeovers.Load(), want, raced.Load())
		tally.check(t, "takeovers")
		if got := takeovers.Load(); got < int64(want) {
			t.Errorf("only %d takeovers of %d: the stress did not stress the takeover", got, want)
		}
	})
}

var errNoRace = errors.New("QUIC won the race: no takeover")

// stressTakeover runs one share across its parties' takeovers: the
// takeovers it saw, and its error; l logs its end (nil: none).
func stressTakeover(cl *Client, l *stressLogger) (_ int, rerr error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	o, err := cl.Open(ctx, KindPair, 0)
	if err != nil {
		return 0, fmt.Errorf("open: %w", err)
	}
	snd := o.Mailbox.(*HTTPMailbox)
	defer snd.Close()
	rcv, err := cl.ClaimSID(ctx, o.SID)
	if err != nil {
		return 0, fmt.Errorf("claim: %w", err)
	}
	defer rcv.Close()
	defer func() { // a failure names its carriers' breaks (a break loses what was in it: the Conn resends, raw frames have none)
		if rerr != nil && !errors.Is(rerr, errNoRace) {
			ns, _ := snd.Reconnects()
			nr, _ := rcv.Reconnects()
			rerr = fmt.Errorf("%w (carrier breaks: sender %d, receiver %d)", rerr, ns, nr)
			if ns+nr > 0 {
				rerr = fmt.Errorf("%w %w", rerr, errStressBroke)
			}
		}
		if l != nil {
			l.done(snd.tok, rcv.tok, rerr)
		}
	}()
	for _, st := range []struct {
		from, to *HTTPMailbox
		f        Frame
	}{
		{rcv, snd, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
		{snd, rcv, Frame{Kind: FramePAKE, Body: make([]byte, 33)}},
		{rcv, snd, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
		{snd, rcv, Frame{Kind: FrameConfirm, Body: make([]byte, 32)}},
	} {
		if err := st.from.Send(ctx, st.f); err != nil {
			return 0, fmt.Errorf("handshake: %w", err)
		}
		if _, err := st.to.Recv(ctx); err != nil {
			return 0, fmt.Errorf("handshake: %w", err)
		}
	}
	for _, mb := range []*HTTPMailbox{snd, rcv} {
		if c, err := mb.carrier(ctx); err != nil {
			return 0, err
		} else if c.quic {
			return 0, errNoRace
		}
	}
	const n = 200 // 8 KiB each: the takeover comes at the first REC read
	errs := make(chan error, 4)
	for _, p := range [][2]*HTTPMailbox{{snd, rcv}, {rcv, snd}} {
		from, to := p[0], p[1]
		go func() {
			for i := range n {
				b := binary.BigEndian.AppendUint32(make([]byte, 0, 8<<10), uint32(i)) // #nosec G115 -- i < n
				if err := from.Send(ctx, Frame{Kind: FrameWord, Body: append(b, make([]byte, 8<<10-4)...)}); err != nil {
					errs <- err
					return
				}
				if i%20 == 0 {
					sleepIn(time.Millisecond) // a spare may come mid-transfer
				}
			}
			errs <- nil
		}()
		go func() {
			for i := range n {
				f, err := to.Recv(ctx)
				if err != nil {
					errs <- err
					return
				}
				if f.Kind != FrameWord || len(f.Body) < 4 || binary.BigEndian.Uint32(f.Body) != uint32(i) { // #nosec G115 -- i < n
					errs <- fmt.Errorf("%w: REC %d arrived as %s %x", errStressLost, i, f.Kind, f.Body[:min(4, len(f.Body))])
					return
				}
			}
			errs <- nil
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			return 0, err
		}
	}
	took := 0
	for _, mb := range []*HTTPMailbox{snd, rcv} {
		if c, err := mb.carrier(ctx); err == nil && c.quic {
			took++
		}
	}
	return took, nil
}

// cutPlan cuts the carriers of armed ends: from arm on, each end's
// carriers (the current one first) are cut, one cut each, until per cuts;
// where, from its seed.
type cutPlan struct {
	per                    int
	mu                     sync.Mutex
	armed                  map[string]*cutEnd // by token
	cut, boundary, reading atomic.Int64
}

type cutEnd struct {
	rng  *rand.Rand
	left int
	cur  *cutConn
}

// arm starts cutting tok's carriers.
func (p *cutPlan) arm(tok string, seed uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.end(tok)
	e.rng = rand.New(rand.NewPCG(seed, 0x5eed)) // #nosec G404 -- a test's choices
	e.left = p.per
	if e.cur != nil {
		p.plan(e, e.cur)
	}
}

func (p *cutPlan) end(tok string) *cutEnd {
	e := p.armed[tok]
	if e == nil {
		e = &cutEnd{}
		p.armed[tok] = e
	}
	return e
}

// plan picks c's cut (p.mu held): read or write side, at the start of or
// inside one of the next six frames on it.
func (p *cutPlan) plan(e *cutEnd, c *cutConn) {
	if e.rng == nil || e.left == 0 {
		return
	}
	e.left--
	fc, mu := c.rd, &c.rmu
	if e.rng.IntN(2) == 0 {
		fc, mu = c.wr, &c.wmu
	}
	k, mid := 1+e.rng.IntN(6), e.rng.IntN(2) == 0
	mu.Lock()
	fc.k, fc.mid = fc.frame+k, mid
	mu.Unlock()
}

func (p *cutPlan) dial(ctx context.Context, c *Client, k Kind, tok string) (io.ReadWriteCloser, bool, error) {
	rwc, broke, err := DialUpgrade(ctx, c, k, tok)
	if err != nil {
		return nil, broke, err
	}
	cc := &cutConn{ReadWriteCloser: rwc, plan: p, rd: &frameCut{k: -1, midLeft: -1}, wr: &frameCut{k: -1, midLeft: -1}}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.end(tok)
	e.cur = cc
	p.plan(e, cc)
	return cc, false, nil
}

// cutConn is a carrier whose frames are tracked each way, cut once where
// its plan says.
type cutConn struct {
	io.ReadWriteCloser
	plan     *cutPlan
	rmu, wmu sync.Mutex
	rd, wr   *frameCut
	once     sync.Once
	dead     atomic.Bool
}

var errCut = errors.New("the stress cut the carrier")

func (c *cutConn) cutNow(reading bool, fc *frameCut) {
	c.once.Do(func() {
		c.dead.Store(true)
		c.plan.cut.Add(1)
		if !fc.mid {
			c.plan.boundary.Add(1)
		}
		if reading {
			c.plan.reading.Add(1)
		}
		_ = c.ReadWriteCloser.Close()
	})
}

func (c *cutConn) Read(b []byte) (int, error) {
	if c.dead.Load() {
		return 0, errCut
	}
	n, err := c.ReadWriteCloser.Read(b)
	c.rmu.Lock()
	m, at := c.rd.advance(b[:n])
	c.rmu.Unlock()
	if at {
		c.cutNow(true, c.rd)
		return m, nil // what came before the cut; the next read fails
	}
	return n, err
}

func (c *cutConn) Write(b []byte) (int, error) {
	if c.dead.Load() {
		return 0, errCut
	}
	c.wmu.Lock()
	m, at := c.wr.advance(b)
	c.wmu.Unlock()
	if !at {
		return c.ReadWriteCloser.Write(b)
	}
	w, _ := c.ReadWriteCloser.Write(b[:m])
	c.cutNow(false, c.wr)
	return w, errCut
}

// frameCut tracks one direction's frames and finds its cut: at the start
// of frame k (counted from 0 on this carrier; -1: none), or mid, after its
// header and half its body.
type frameCut struct {
	k       int
	mid     bool
	frame   int // frames whose header was passed
	hdr     [frameHeader]byte
	hn      int // header bytes passed of the current frame
	body    int // body bytes left of the current frame
	midLeft int // body bytes before a mid cut (-1: none pending)
}

// advance passes b: how many of its bytes come before the cut, and
// whether the cut falls in b.
func (f *frameCut) advance(b []byte) (int, bool) {
	i := 0
	for i < len(b) {
		if f.body == 0 && f.hn == 0 && !f.mid && f.frame == f.k {
			return i, true
		}
		if f.body == 0 {
			f.hdr[f.hn] = b[i]
			f.hn++
			i++
			if f.hn == frameHeader {
				f.hn = 0
				f.body = int(f.hdr[1])<<16 | int(f.hdr[2])<<8 | int(f.hdr[3])
				cur := f.frame
				f.frame++
				f.midLeft = -1
				if f.mid && cur == f.k {
					if f.midLeft = f.body / 2; f.midLeft == 0 {
						return i, true
					}
				}
			}
			continue
		}
		take := min(f.body, len(b)-i)
		if f.midLeft > 0 && take >= f.midLeft {
			return i + f.midLeft, true
		}
		if f.midLeft > 0 {
			f.midLeft -= take
		}
		f.body -= take
		i += take
	}
	return len(b), false
}
