// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// quicBudgets holds the Budget each test's newQUICRelay carriers get
// (*testing.T -> int64; none: 0, no budget).
var quicBudgets sync.Map

func withQUICBudget(t *testing.T, b int64) {
	t.Helper()
	quicBudgets.Store(t, b)
	t.Cleanup(func() { quicBudgets.Delete(t) })
}

func quicBudgetOf(t *testing.T) int64 {
	b, _ := quicBudgets.Load(t)
	n, _ := b.(int64)
	return n
}

// TestBoxBudgetFormula: the 1 GiB share relay (GOMEMLIMIT 35 % of RAM,
// 375809638; or none set and MemTotal 1048576 kB) at 40 MiB idle gets a
// box of the limit less 15 % and the idle RSS; the caps held inside it:
// shares at 1.5 MiB each (176), stalled at half of it over 8 MiB (16). No
// limit known: no box, the caps as they are.
func TestBoxBudgetFormula(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mi := filepath.Join(dir, "meminfo")
	if err := os.WriteFile(mi, []byte("MemTotal:        1048576 kB\nMemFree:  1 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m := memTotalOf(mi); m != 1<<30 {
		t.Fatalf("MemTotal of 1 GiB: %d bytes", m)
	}
	const idle = 40 << 20
	for _, c := range []struct {
		name          string
		lim, memTotal int64
		want          int64
	}{
		{"GOMEMLIMIT", 375809638, 0, 375809638 - 375809638/100*15 - idle},
		{"no GOMEMLIMIT: 35 % of MemTotal", math.MaxInt64, 1 << 30, 375809630 - 375809630/100*15 - idle},
		{"no GOMEMLIMIT: 35 % of MemTotal", 0, 1 << 30, 375809630 - 375809630/100*15 - idle},
		{"neither", math.MaxInt64, 0, 0},
		{"idle past the limit", 30 << 20, 0, 0},
	} {
		if got := boxBudget(c.lim, c.memTotal, idle); got != c.want {
			t.Errorf("%s: box %d, want %d", c.name, got, c.want)
		}
	}
	box := boxBudget(375809638, 0, idle)
	l := Limits{Sessions: 640, Stalled: 36}.WithinBox(box)
	if l.Sessions != 176 || l.Stalled != 16 {
		t.Fatalf("1 GiB caps: %d shares, %d stalled; want 176, 16", l.Sessions, l.Stalled)
	}
	if l := (Limits{Sessions: 100, Stalled: 5}).WithinBox(box); l.Sessions != 100 || l.Stalled != 5 {
		t.Fatalf("caps under the box's: %+v, want them kept", l)
	}
	if l := (Limits{Sessions: 640, Stalled: 0}).WithinBox(box); l.Stalled != 16 {
		t.Fatalf("no stalled cap (0): %d, want the box's 16", l.Stalled)
	}
	if l := (Limits{Sessions: 1, Stalled: 1}).WithinBox(relayWindow); l.Stalled != 1 {
		t.Fatalf("a tiny box: stalled %d, want at least 1", l.Stalled)
	}
	if l := DefaultLimits.WithinBox(0); l != DefaultLimits {
		t.Fatalf("no box: %+v, want the caps as they are", l)
	}
	if m := memTotalOf(filepath.Join(dir, "none")); m != 0 {
		t.Fatalf("no meminfo: %d, want 0", m)
	}
	sm := filepath.Join(dir, "statm")
	if err := os.WriteFile(sm, []byte("9000 25 3 1 0 7 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := selfRSS(sm); r != 25*int64(os.Getpagesize()) {
		t.Fatalf("statm's 25 resident pages: %d bytes", r)
	}
}

// measuredQUICLeg is what a QUIC carrier leg holds of the relay's RSS at
// its worst (check-scaling: a stalled QUIC transfer held 2.83-3.11 MiB
// with the hop resume's keep), measuredTCPBase a stalled share on TCP
// without its keep (check-scaling gate 6: 415-431 KiB a held transfer),
// measuredTCPShare that and the keep a stalled receiver's socket lets the
// relay write uncharged (tcpKeepFree).
const (
	measuredQUICLeg  = 3107 << 10
	measuredTCPBase  = 431 << 10
	measuredTCPShare = measuredTCPBase + tcpKeepFree
)

// TestShareReserveCoversTCPKeep: a share's charge covers its TCP
// carrier's stalled worst case, its keep up to tcpKeepFree included (a
// resumable carrier keeps what it wrote until the party's ACK; a receiver
// that stopped reading sends none). Go mutant share-tcp-base (512 KiB,
// the base without the keep) fails it.
func TestShareReserveCoversTCPKeep(t *testing.T) {
	t.Parallel()
	if measuredTCPShare > shareReserve {
		t.Fatalf("a stalled TCP share holds %d KiB (%d base, %d keep), its charge is %d KiB", measuredTCPShare>>10, measuredTCPBase>>10, tcpKeepFree>>10, shareReserve>>10)
	}
}

// TestQUICPoolCharges: on the 1 GiB share relay's box with an admission
// cap of 150 shares (the box holds 176), the QUIC pool is what the full cap leaves; the legs it
// accepts at legCost, every share admitted on TCP besides, hold no more
// than the box at their measured costs (mutant quic-leg-tcp-cost: a leg
// charged a TCP share's 1.5 MiB admits twice the legs, past the
// box), and every leg past the pool is refused (it stays on TCP) while the
// shares' room is untouched (mutant quic-pool-takes-share-room).
func TestQUICPoolCharges(t *testing.T) {
	t.Parallel()
	box := boxBudget(375809638, 0, 40<<20)
	l := Limits{Sessions: 150}.WithinBox(box)
	pool := l.QUICPool(box)
	if want := box - 150*shareReserve; pool != want {
		t.Fatalf("pool %d, want the box %d less 150 shares at 1.5 MiB (%d)", pool, box, want)
	}
	b := newQUICBudget(pool)
	legs := 0
	for ; legs < 10_000; legs++ {
		if _, err := b.connContext(t.Context(), nil); err != nil {
			break
		}
	}
	if b.room() {
		t.Fatal("Room after the pool refused a leg")
	}
	if mem := int64(l.Sessions)*measuredTCPShare + int64(legs)*measuredQUICLeg; mem > box {
		t.Fatalf("%d shares on TCP and %d QUIC legs hold %d MiB at their measured costs, past the box's %d MiB: a leg is charged less than it holds", l.Sessions, legs, mem>>20, box>>20)
	}
	if legs == 0 {
		t.Fatal("the 1 GiB relay's pool takes no QUIC leg")
	}
	if l.QUICPool(int64(l.Sessions)*shareReserve) != 0 || (Limits{Sessions: 400}).QUICPool(0) != 0 {
		t.Fatal("a box the shares fill leaves the QUIC legs a pool")
	}
	empty := newQUICBudget(0)
	if empty.room() {
		t.Fatal("an empty pool has room")
	}
	if _, err := empty.connContext(t.Context(), nil); err == nil {
		t.Fatal("an empty pool accepted a leg")
	}
	if !(&QUICCarriers{}).Room() {
		t.Fatal("carriers without a pool: no room")
	}
}

// TestQUICBudgetRefusesOver: a relay whose pool holds one leg: the first party's carrier is QUIC, the second's QUIC
// connection is refused and its race takes the HTTPS stream; the share
// completes, the grant never passes the budget, and once both are gone
// every window is back.
func TestQUICBudgetRefusesOver(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		withQUICBudget(t, legCost)
		qr := newQUICRelay(t, true)
		qr.tn.headStart = 5 * time.Second // QUIC first; TCP only after QUIC failed
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, smb, rmb := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 256, nil)
		if q, tc := qr.quic.Load(), qr.tcp.Load(); q == 0 || tc == 0 {
			t.Fatalf("carriers: %d over QUIC, %d over TCP; want one of each (the budget holds one connection)", q, tc)
		}
		g, peak := qr.q.budget.counts()
		if peak > legCost {
			t.Fatalf("granted peaked at %d, over the budget %d", peak, legCost)
		}
		_ = smb.Close()
		_ = rmb.Close()
		for deadline := time.Now().Add(10 * time.Second); g != 0 && time.Now().Before(deadline); g, _ = qr.q.budget.counts() {
			time.Sleep(50 * time.Millisecond)
		}
		if g != 0 {
			t.Fatalf("%d bytes still granted after every connection closed: a leak", g)
		}
	})
}

// TestQUICBudgetGrows: within the budget a connection's window grows past
// its first while its reader keeps up, never past relayMaxWindow, and the
// grant never passes the budget: a roomy one, and one with room for a
// single growth.
func TestQUICBudgetGrows(t *testing.T) {
	t.Parallel()
	for _, budget := range []int64{2*legCost + 3*relayMaxWindow, 2*legCost + relayWindow} {
		t.Run(strconv.FormatInt(budget>>10, 10)+"KiB", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				withQUICBudget(t, budget)
				// auto-tuning grows a window consumed within about two round
				// trips: at 20 ms -race's reads on a loaded Linux VM missed it
				// (granted stayed at the first windows, 5 of ~300 make ci runs)
				qr := newQUICRelayWrap(t, true, "127.0.0.1:443", sendDelayed(100*time.Millisecond))
				qr.tn.headStart = 5 * time.Second
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute) // a bound against a hang only
				defer cancel()
				s, r, _, rmb := shareConns(t, ctx, qr.cl)
				moveToQUIC(t, ctx, rmb)
				// 1 MiB at a time until the grant grew (the state, not a fixed
				// 32 MiB in 60 s: under -race on a loaded Linux VM it moved 20)
				_, peak := qr.q.budget.counts()
				for i := 0; peak <= 2*legCost && i < 64; i++ {
					transfer(t, ctx, s, r, 64, nil)
					_, peak = qr.q.budget.counts()
				}
				if peak <= 2*legCost || peak > budget {
					t.Fatalf("granted peaked at %d: want past both legs' charges (%d), within the budget %d", peak, 2*legCost, budget)
				}
				qr.q.budget.mu.Lock()
				defer qr.q.budget.mu.Unlock()
				for g := range qr.q.budget.grants {
					if g.w > legCost+relayMaxWindow {
						t.Fatalf("a leg's charge %d, over legCost and relayMaxWindow %d", g.w, legCost+relayMaxWindow)
					}
				}
			})
		})
	}
}

// sendDelayed delays the relay's socket by d/2 each way (shaper): a
// round trip of d on loopback, where quic-go's auto-tuning can tell a
// reader that keeps up.
func sendDelayed(d time.Duration) func(net.PacketConn) net.PacketConn {
	return newShaper(d / 2).wrap
}

// TestQUICKeepCharged: the relay's keep of what it wrote to a receiver
// (the hop resume) past keepFree is charged to the leg's grant; a pool that
// holds the two legs and little more refuses its growth, the relay writes
// no more until the receiver's ACKs free some, the grant never passes the
// budget, and the share completes intact (backpressure, never a drop;
// spec/QUICBudget.tla Keep; mutant keep-unbudgeted).
func TestQUICKeepCharged(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const budget = 2*legCost + 256<<10
		withQUICBudget(t, budget)
		qr := newQUICRelay(t, true)
		qr.tn.headStart = 5 * time.Second // both legs on QUIC
		qr.tn.keepFree = 64 << 10
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s, r, _, rmb := shareConns(t, ctx, qr.cl)
		moveToQUIC(t, ctx, rmb)
		transfer(t, ctx, s, r, 256, func() {
			time.Sleep(2 * time.Second) // the receiver stops reading; the sender goes on
		})
		if q := qr.quic.Load(); q < 2 {
			t.Fatalf("%d carriers over QUIC, want both legs", q)
		}
		if _, peak := qr.q.budget.counts(); peak > budget {
			t.Fatalf("granted peaked at %d, over the budget %d: the keep grew without its charge", peak, budget)
		}
	})
}

// TestTCPKeepCharged: a TCP carrier's keep past tcpKeepFree is charged to
// the QUIC pool (one grant of its own): a receiver that stops reading
// holds the granted total inside the pool, the transfer still completes,
// and the carrier's charge is given back at its end (spec Keep, KeepAck;
// mutant tcp-keep-unbudgeted).
func TestTCPKeepCharged(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const budget = 256 << 10
		withQUICBudget(t, budget)
		qr := newQUICRelay(t, true)
		qr.tn.tcpKeepFree = 64 << 10
		qr.slowQUIC.Store(int64(time.Hour)) // both legs stay on TCP
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s, r, _, _ := shareConns(t, ctx, qr.cl)
		transfer(t, ctx, s, r, 256, func() {
			time.Sleep(2 * time.Second) // the receiver stops reading; the sender goes on
		})
		_, peak := qr.q.budget.counts()
		if peak == 0 {
			t.Fatal("nothing charged: the TCP carrier's keep grew outside the pool")
		}
		if peak > budget {
			t.Fatalf("granted peaked at %d, over the budget %d: the keep grew without its charge", peak, budget)
		}
	})
}

// TestKeepFloorCoversAckInterval: a carrier whose pool is spent still
// flows: its free keep holds the reader's ACK interval (hopAckEvery
// frames), so the relay never waits for the reader's ping (seconds; a
// flowing transfer would look stalled and be evicted: gate 7).
func TestKeepFloorCoversAckInterval(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		withQUICBudget(t, 1) // spent: nothing past the free keep fits
		qr := newQUICRelay(t, true)
		qr.slowQUIC.Store(int64(time.Hour)) // both legs stay on TCP
		qr.tn.ping = time.Minute            // no ACK at a ping within the test
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, _, _ := shareConns(t, ctx, qr.cl)
		start := time.Now()
		transfer(t, ctx, s, r, 256, nil)
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("256 records took %v: the relay waited for the reader's ping", d)
		}
	})
}

// TestKeepWithoutAPoolFlows: a relay with no QUIC pool holds a carrier's
// keep at its free floor, and a receiver that reads never meets it: its
// ACKs free the keep as it goes, and one that stops for a while gets every
// record once it reads again.
func TestKeepWithoutAPoolFlows(t *testing.T) {
	t.Parallel()
	for name, pause := range map[string]time.Duration{"reads on": 0, "stops for 2 s": 2 * time.Second} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				qr := newQUICRelay(t, true)
				if qr.q.budget != nil {
					t.Fatal("the relay has a pool")
				}
				qr.slowQUIC.Store(int64(time.Hour)) // both legs stay on TCP
				qr.tn.ping = time.Minute            // no ACK at a ping within the test
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				s, r, _, _ := shareConns(t, ctx, qr.cl)
				start := time.Now()
				transfer(t, ctx, s, r, 256, func() { time.Sleep(pause) })
				if d := time.Since(start); d > pause+10*time.Second {
					t.Fatalf("256 records took %v: the relay waited for the reader's ping", d)
				}
			})
		})
	}
}

// TestAckBeforeTheWaitIsSeen: an ACK that frees kept frames after the
// writer found no room and before it waits still wakes it, the first wait
// included. Red before (Go mutant ack-before-wait-lost): the first wait
// made the channel, so an ACK just before it told nobody, and the relay
// held the next frame until a later ACK or the share's end.
func TestAckBeforeTheWaitIsSeen(t *testing.T) {
	t.Parallel()
	var h hopOut
	h.add(Frame{Kind: FrameWord, Body: make([]byte, 8)})
	if !h.ack(1) {
		t.Fatal("the ACK freed nothing")
	}
	select {
	case <-h.freed():
	default:
		t.Fatal("the ACK came before the wait and was not seen")
	}
}

// TestReaderAcksByBytes: a reader ACKs every hopAckBytes (256 KiB) too,
// not only every hopAckEvery frames: a relay whose free keep is a little
// over 256 KiB, its pool spent, still flows on the reader's ACKs. Red
// before (Go mutant ack-by-frames-only): 16 full frames, ~1 MiB, before
// an ACK, and the relay waited for the reader's ping.
func TestReaderAcksByBytes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		withQUICBudget(t, 1) // spent: nothing past the free keep fits
		qr := newQUICRelay(t, true)
		qr.tn.tcpKeepFree = hopAckBytes + 2*sendFrame
		qr.slowQUIC.Store(int64(time.Hour)) // both legs stay on TCP
		qr.tn.ping = time.Minute            // no ACK at a ping within the test
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		snd, rcv := rawPair(ctx, t, qr)
		start := time.Now()
		go func() {
			for range 64 { // 4 MiB in full frames
				if snd.Send(ctx, Frame{Kind: FrameWord, Body: make([]byte, MaxFrame)}) != nil {
					return
				}
			}
		}()
		for i := range 64 {
			if _, err := rcv.Recv(ctx); err != nil {
				t.Fatalf("frame %d: %v", i, err)
			}
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("64 full frames took %v: the relay waited for the reader's ping", d)
		}
	})
}

// TestQUICKeepFloorCoversAckInterval: the same on QUIC legs whose pool
// holds their charge and nothing more.
func TestQUICKeepFloorCoversAckInterval(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		withQUICBudget(t, 2*legCost)
		qr := newQUICRelay(t, true)
		qr.tn.headStart = 5 * time.Second // both legs on QUIC
		qr.tn.ping = time.Minute
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		s, r, _, rmb := shareConns(t, ctx, qr.cl)
		moveToQUIC(t, ctx, rmb)
		start := time.Now()
		transfer(t, ctx, s, r, 256, nil)
		if q := qr.quic.Load(); q < 2 {
			t.Fatalf("%d carriers over QUIC, want both legs", q)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("256 records took %v: the relay waited for the reader's ping", d)
		}
	})
}
