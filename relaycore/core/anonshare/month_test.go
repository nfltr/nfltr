// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/orgaudit/crashfs"
)

// hs is the bytes a share's handshake relays (confirm's four frames).
const hs = 33 + 33 + 32 + 32

func monthOn(t *testing.T, x *crashfs.FS, budget int64, now time.Time) *Month {
	t.Helper()
	m, err := openMonth(x, filepath.Join("d", "month"), budget, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A month at its budget refuses new shares (ErrNotHere, notice 19, 503,
// a next step) and the next UTC month counts from 0 (RelayBudget.tla Roll).
func TestMonthRollover(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	m := monthOn(t, &crashfs.FS{}, 100, now)
	if err := m.count(now, 100); err != nil {
		t.Fatal(err)
	}
	err := m.admit(now)
	if !errors.Is(err, ErrNotHere) || !strings.Contains(err.Error(), "next listed relay") || !strings.Contains(err.Error(), "this month") {
		t.Fatalf("at the budget: %v, want ErrNotHere naming the month and the next step", err)
	}
	if n, _ := noticeOf(err); n != NoticeNotHere || HTTPStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("at the budget: notice %d, status %d (want 19, 503)", n, HTTPStatus(err))
	}
	jan := now.Add(2 * time.Minute)
	if err := m.admit(jan); err != nil || m.Used(jan) != 0 {
		t.Fatalf("the next month: %v, used %d (want admitted, 0)", err, m.Used(jan))
	}
}

// A restart (and a power loss) reads the month's count back: at least
// every byte counted, at most a chunk more (RelayBudget.tla Restart;
// mutant month-restart-zero); a clock stepped back keeps the month.
func TestMonthRestartKeepsTheCount(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "month")
	m, err := OpenMonth(path, 1<<40, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := m.count(now, monthChunk/2+1); err != nil {
			t.Fatal(err)
		}
	}
	m2, err := OpenMonth(path, 1<<40, 0, now) // the relay restarted
	if err != nil {
		t.Fatal(err)
	}
	if u := m2.Used(now); u < m.Used(now) || u > m.Used(now)+m.chunk {
		t.Fatalf("after a restart: %d, want %d..%d", u, m.Used(now), m.Used(now)+m.chunk)
	}
	back, err := OpenMonth(path, 1<<40, 0, now.AddDate(0, -1, 0)) // a clock stepped back a month
	if err != nil {
		t.Fatal(err)
	}
	if back.Used(now.AddDate(0, -1, 0)) < m.Used(now) {
		t.Fatalf("a clock stepped back forgot the month: %d < %d (mutant month-roll-back)", back.Used(now), m.Used(now))
	}

	x := &crashfs.FS{}
	c := monthOn(t, x, 1000, now)
	if err := c.count(now, 999); err != nil {
		t.Fatal(err)
	}
	x.Crash()
	if c2 := monthOn(t, x, 1000, now); c2.Used(now) < 999 || c2.admit(now) == nil {
		t.Fatalf("after a power loss: %d counted and admitted (want >= 999, refused: the reservation covers the budget)", c2.Used(now))
	}
	if next := monthOn(t, x, 1000, now.AddDate(0, 1, 0)); next.Used(now.AddDate(0, 1, 0)) != 0 {
		t.Fatalf("a restart in the next month: %d, want 0", next.Used(now.AddDate(0, 1, 0)))
	}
}

// A line that is no count refuses the start, naming the file and the
// fix; a torn last line (a crash) is cut; of two relays' lines (one takes
// over from the other) the larger counts.
func TestMonthFileLines(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("2026-12 100\nnot a count\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenMonth(bad, 1000, 0, now); err == nil || !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "restore the file from a backup") {
		t.Fatalf("a bad line: %v, want a refusal naming line 2 and the fix", err)
	}
	torn := filepath.Join(dir, "torn")
	if err := os.WriteFile(torn, []byte("2026-12 100\n2026-12 2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, err := OpenMonth(torn, 1000, 0, now); err != nil || m.Used(now) != 100 {
		t.Fatalf("a torn last line: %v, want the line before it (100)", err)
	}
	two := filepath.Join(dir, "two")
	if err := os.WriteFile(two, []byte("2026-11 900\n2026-12 500\n2026-12 300\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, err := OpenMonth(two, 1000, 0, now); err != nil || m.Used(now) != 500 {
		t.Fatalf("two relays' lines: %v, want the larger (500)", err)
	}
}

// A reservation that does not reach the disk counts nothing and ends
// the share (RelayBudget.tla ReserveFail; mutant month-apply-first).
func TestMonthFailedWriteEndsTheShare(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		x := &crashfs.FS{}
		r := NewRendezvous(DefaultLimits, clk.now)
		r.Month = monthOn(t, x, 1<<40, clk.now())
		s, rv := paired(t, r)
		x.FailSync(errors.New("no space left on device"))
		r.Month.held = r.Month.used // the next frame needs a reservation
		ctx, cancel := short()
		defer cancel()
		err := s.Send(ctx, rec())
		if err == nil || !strings.Contains(err.Error(), "could not record this month's relayed bytes") {
			t.Fatalf("a failed reservation: %v, want the share ended naming it", err)
		}
		if r.Month.Used(clk.now()) != hs {
			t.Fatalf("a failed reservation counted the frame: %d", r.Month.Used(clk.now()))
		}
		if _, err := rv.Recv(ctx); err == nil {
			t.Fatal("the receiver got a frame the file did not cover")
		}
	})
}

// Concurrent opens at the edge: below the budget every open is admitted;
// once a byte reaches it every open is refused before anything opens,
// while the shares already flowing finish and every byte is counted once
// (mutant month-no-budget). Pairing (/p) is not refused.
func TestMonthConcurrentOpensAtTheEdge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		const n = 16
		lim := DefaultLimits
		lim.PerHour = 10 * n
		r := NewRendezvous(lim, clk.now)
		budget := int64(n*hs + 1)
		r.Month = monthOn(t, &crashfs.FS{}, budget, clk.now())
		opens := func(want error) {
			var wg sync.WaitGroup
			errs := make([]error, n)
			for i := range n {
				wg.Go(func() { _, errs[i] = r.Open(KindShare, ip(i), 0) })
			}
			wg.Wait()
			for _, err := range errs {
				if !errors.Is(err, want) && (want != nil || err != nil) {
					t.Fatalf("an open at %d of %d bytes: %v, want %v", r.Month.Used(clk.now()), budget, err, want)
				}
			}
		}
		type pair struct{ s, rv *RelayEnd }
		ps := make([]pair, n)
		for i := range ps {
			ps[i].s, ps[i].rv = paired(t, r)
		}
		if r.Month.Used(clk.now()) != budget-1 {
			t.Fatalf("used %d, want %d", r.Month.Used(clk.now()), budget-1)
		}
		opens(nil)
		before := len(r.bySID)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		for _, p := range ps { // the flowing shares, past the budget at once
			wg.Go(func() {
				if err := p.s.Send(ctx, Frame{FrameWord, make([]byte, 10)}); err != nil {
					t.Error(err)
				}
				if _, err := p.rv.Recv(ctx); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if got := r.Month.Used(clk.now()); got != budget-1+10*n {
			t.Fatalf("used %d, want %d: every byte once", got, budget-1+10*n)
		}
		opens(ErrNotHere)
		if len(r.bySID) != before {
			t.Fatalf("a refused open opened a session: %d, want %d", len(r.bySID), before)
		}
		if _, err := r.Open(KindPair, ipA, 0); err != nil {
			t.Fatalf("a pairing at the budget: %v", err)
		}
	})
}

// A Plus pass at a relay at its month's budget is refused before it is
// spent: kept, it opens once the next month starts.
func TestMonthKeepsThePass(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r, _, toks, _ := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 1)
	r.Month = monthOn(t, &crashfs.FS{}, 1, clk.now())
	if err := r.Month.count(clk.now(), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{}); !errors.Is(err, ErrNotHere) || errors.Is(err, ErrPass) {
		t.Fatalf("a pass at the month's budget: %v, want ErrNotHere", err)
	}
	clk.add(23 * 24 * time.Hour) // 2027-01-01, the pass's key still valid
	if _, err := r.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{}); err != nil {
		t.Fatalf("the kept pass the next month: %v", err)
	}
}

// The free relay's limit of the month's count (Month.Free, RelayBudget.tla
// Open): at it a share without a pass opens for signalling only and says
// until when, a share that flows goes on, and Plus shares and pairs open as
// ever. A restart, and a clock stepped back, keep it; the next UTC month
// opens the free relay by itself.
func TestMonthFreeLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		clk := newClock()
		r, _, toks, _ := passRelay(t, DefaultLimits, clk, 10*MaxFrame, 1)
		x := &crashfs.FS{}
		open := func(now time.Time) *Month {
			t.Helper()
			m, err := openMonth(x, filepath.Join("d", "month"), 0, 1000, now)
			if err != nil {
				t.Fatal(err)
			}
			return m
		}
		r.Month = open(clk.now())
		flows, err := r.Open(KindShare, ipA, 0)
		if err != nil || flows.Signal {
			t.Fatalf("under the limit: %v (signal %v)", err, flows.Signal)
		}
		claimed, _, err := r.ClaimChannel(flows.Channel, At{}, ipA)
		if err != nil {
			t.Fatal(err)
		}
		confirm(t, flows.Mailbox, claimed)
		send := func(when string) {
			t.Helper()
			if err := flows.Mailbox.Send(t.Context(), Frame{FrameWord, make([]byte, 1000)}); err != nil {
				t.Fatalf("a share that flows, %s: %v", when, err)
			}
			if _, err := claimed.Recv(t.Context()); err != nil {
				t.Fatalf("a share that flows, %s: %v", when, err)
			}
		}
		send("as the limit is reached")
		paused := func(when string) {
			t.Helper()
			o, err := r.Open(KindShare, ipA, 5_000_000_000)
			if err != nil || !o.Signal || !errors.Is(o.Paused, ErrPausedMonth) || !errors.Is(o.Paused, ErrPaused) {
				t.Fatalf("%s: %v (signal %v, %v), want signalling only until the month turns", when, err, o.Signal, o.Paused)
			}
		}
		paused("at the limit")
		send("past the limit")
		if o, err := r.OpenPass(KindShare, ipA, 0, toks[0], sh1, At{}); err != nil || o.Signal {
			t.Fatalf("a Plus share at the limit: %v (signal %v)", err, o.Signal)
		}
		if o, err := r.Open(KindPair, ipA, 0); err != nil || o.Signal {
			t.Fatalf("a pair at the limit: %v (signal %v)", err, o.Signal)
		}
		if err := r.ChainAdmit(); !errors.Is(err, ErrPausedMonth) {
			t.Fatalf("a claim to carry to another relay: %v, want ErrPausedMonth", err)
		}
		if n, text := noticeOf(ErrPausedMonth); n != NoticePaused || errOf(n, text) != ErrPausedMonth || HTTPStatus(ErrPausedMonth) != http.StatusServiceUnavailable {
			t.Fatalf("ErrPausedMonth on the wire: notice %d, back %v", n, errOf(n, text))
		}
		r.SetFreeRelayPaused(true) // a switch says no date
		if o, err := r.Open(KindShare, ipA, 0); err != nil || o.Paused != ErrPaused {
			t.Fatalf("switched off too: %v (%v), want ErrPaused", err, o.Paused)
		}
		r.SetFreeRelayPaused(false)

		now := clk.now()
		r.Month = open(now)
		paused("after a restart")
		r.Month = open(now.AddDate(0, -1, 0))
		paused("after a restart with the clock a month back")
		next := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC)
		if m := open(next.Add(-time.Second)); !m.FreeOver(next.Add(-time.Second)) || m.FreeOver(next) || m.FreeOver(next.Add(-time.Second)) {
			t.Fatal("want the free relay paused to the month's last second, open from the 1st, and still open with the clock a second back")
		}
	})
}

// A client that says its share goes direct and sends its files over the relay
// all the same, as frames and as relayed sessions at once, gets SignalBytes
// of them (RelayBudget.tla SignalBounded), and all of it is counted.
func TestMonthFreeLimitLyingClient(t *testing.T) {
	t.Parallel()
	clk := newClock()
	r := NewRendezvous(DefaultLimits, clk.now)
	m := monthOn(t, &crashfs.FS{}, 1<<40, clk.now())
	m.Free = 1
	r.Month = m
	if err := m.count(clk.now(), 1); err != nil {
		t.Fatal(err)
	}
	o, err := r.Open(KindShare, ipA, 0)
	if err != nil || !o.Signal {
		t.Fatalf("%v (signal %v)", err, o.Signal)
	}
	rcv, _, err := r.ClaimChannel(o.Channel, At{}, ipA)
	if err != nil {
		t.Fatal(err)
	}
	confirm(t, o.Mailbox, rcv)
	b := r.bySID[o.SID]
	b.bound = true // as its BIND would
	leg := BoundShare{r, b}
	var sent int64
	for err = nil; err == nil && sent <= 2*SignalBytes; {
		const n = 1000
		if err = o.Mailbox.Send(t.Context(), Frame{FrameWord, make([]byte, n)}); err == nil {
			sent += n
			_, err = rcv.Recv(t.Context())
		}
		if err == nil {
			if _, err = leg.Take(n); err == nil {
				sent += n
			}
		}
	}
	if !errors.Is(err, ErrPausedMonth) || sent > SignalBytes {
		t.Fatalf("%d bytes carried, then %v; want at most %d, then ErrPausedMonth", sent, err, SignalBytes)
	}
	if got := m.Used(clk.now()) - 1; got < sent || got > SignalBytes {
		t.Fatalf("%d bytes counted for %d carried", got, sent)
	}
}
