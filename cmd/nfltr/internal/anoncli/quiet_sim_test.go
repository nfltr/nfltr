// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
)

// splitShare is one share between two sides with networks of their own
// (sharelab.Split): what each said of its network, when act ran, the
// receiver's last byte came and its last count reached the sender (on the
// logs' clock), and how each side ended.
type splitShare struct {
	said       [2]*netLog // sharelab.Sender's, sharelab.Receiver's
	actAt      time.Duration
	lastByte   time.Duration
	lastCount  time.Duration
	rerr, serr error
}

// runSplit runs a share of size random bytes on path p; act (nil: nothing)
// runs once, when after of them are in.
func runSplit(t *testing.T, seed uint64, p sharelab.Path, loss float64, rates [2]int64, size, after int64, act func(l *sharelab.Lab)) *splitShare {
	t.Helper()
	return runSplitFrom(t, seed, p, loss, rates, size, after, false, nil, act)
}

// runSplitFrom is runSplit, relay only at both ends when relayOnly, whose lab
// from (nil: none) sets before the share opens.
func runSplitFrom(t *testing.T, seed uint64, p sharelab.Path, loss float64, rates [2]int64, size, after int64, relayOnly bool, from, act func(l *sharelab.Lab)) *splitShare {
	t.Helper()
	if act == nil {
		return runSplitPhones(t, seed, p, loss, rates, size, after, relayOnly, from, nil)
	}
	return runSplitPhones(t, seed, p, loss, rates, size, after, relayOnly, from, func(l *sharelab.Lab, _ []phone) { act(l) })
}

// phone is a side whose app can be suspended (Outgoing, Incoming).
type phone interface {
	Pause() bool
	Resume()
}

// runSplitPhones is runSplitFrom whose act gets the sides too, by
// sharelab.Sender and sharelab.Receiver.
func runSplitPhones(t *testing.T, seed uint64, p sharelab.Path, loss float64, rates [2]int64, size, after int64, relayOnly bool, from func(l *sharelab.Lab), act func(l *sharelab.Lab, sides []phone)) *splitShare {
	t.Helper()
	nf1Viper()
	l := sharelab.Split(t, simNF1Host, seed, p, loss, rates)
	if from != nil {
		from(l)
	}
	env := func(side int) *env {
		return Lab{HTTP: l.HTTPOf[side], List: l.List, NF1: l.NF1, Sender: l.Sender, Receiver: l.Receiver}.env()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	sctx, rctx := WithRelayOnly(withEnv(ctx, env(sharelab.Sender)), relayOnly), withEnv(ctx, env(sharelab.Receiver))
	b := make([]byte, size)
	_, _ = rand.NewChaCha8([32]byte{byte(seed)}).Read(b)
	src, dir := filepath.Join(t.TempDir(), "file.bin"), t.TempDir()
	must(t, os.WriteFile(src, b, 0o600))
	t0 := time.Now()
	q := &splitShare{said: [2]*netLog{{t0: t0}, {t0: t0}}}
	o, err := Share(sctx, l.Home, []string{src})
	must(t, err)
	o.OnNetwork = q.said[sharelab.Sender].on
	done := make(chan error, 1)
	go func() {
		_, err := o.Run(sctx, nil, func(int64) { q.lastCount = time.Since(t0) })
		done <- err
	}()
	tg, err := ParseTarget(l.Own, o.Code)
	must(t, err)
	tg.RelayOnly = relayOnly
	in, err := Claim(rctx, tg)
	must(t, err)
	in.OnNetwork = q.said[sharelab.Receiver].on
	var once sync.Once
	some, acted := make(chan struct{}), make(chan struct{})
	go func() { // never from xfer's callback
		defer close(acted)
		select {
		case <-some:
			q.actAt = time.Since(t0)
			if act != nil {
				act(l, []phone{sharelab.Sender: o, sharelab.Receiver: in})
			}
		case <-ctx.Done():
		}
	}()
	var mu sync.Mutex
	_, q.rerr = in.Accept(rctx, dir, func(n int64) {
		mu.Lock()
		q.lastByte = time.Since(t0)
		mu.Unlock()
		if n >= after {
			once.Do(func() { close(some) })
		}
	})
	q.serr = <-done
	if q.rerr == nil {
		if got, err := os.ReadFile(filepath.Join(dir, "file.bin")); err != nil || !bytes.Equal(got, b) {
			t.Errorf("the received file is not the sent one (%d bytes, want %d): %v", len(got), size, err)
		}
	}
	cancel()
	<-acted
	t.Logf("act at %v, the last byte %v later; the sender said %q and ended: %v; the receiver said %q and ended: %v; %s", q.actAt, q.lastByte-q.actAt, q.said[0], q.serr, q.said[1], q.rerr, l.Stats())
	return q
}

// allCells: LOSSMATRIX_BIG=1 runs every cell of the tests below, else the
// ones with the most on its way.
var allCells = os.Getenv("LOSSMATRIX_BIG") == "1"

// TestStoppedDeviceIsToldInTime: one side of a share falls silent with
// nothing closed (the app frozen, its network gone) while the other's works,
// on every path, on a line of 0.5 MB/s and one of 2. The other says
// peer_stalled within 24 s, once, though up to 40 MiB sent before the stop
// still come in, for over a minute at 0.5 MB/s where UDP is blocked; it
// never says that the transfer moves again, and the share ends as before.
// Not before 15 s without a sign of the other either: a sender hears its
// receiver in steps (each session's count, once a chunk is in: at 0.5 MB/s
// all of them together, every 4 s), so its 15 s run from the last count, not
// from the stop.
func TestStoppedDeviceIsToldInTime(t *testing.T) {
	t.Parallel()
	const fast, slow, mid = 8 << 20, 512 << 10, 2 << 20
	for _, c := range []struct {
		name   string
		silent int
		rates  [2]int64
		always bool
	}{
		{"sender-to-512", sharelab.Sender, [2]int64{fast, slow}, true},
		{"sender-to-2048", sharelab.Sender, [2]int64{fast, mid}, false},
		{"receiver-at-512", sharelab.Receiver, [2]int64{fast, slow}, false},
		{"receiver-at-2048", sharelab.Receiver, [2]int64{fast, mid}, false},
		{"receiver-of-512", sharelab.Receiver, [2]int64{slow, fast}, false},
		{"receiver-of-2048", sharelab.Receiver, [2]int64{mid, fast}, false},
	} {
		for _, p := range sharelab.Paths {
			if !allCells && !c.always && p != sharelab.RelayTCP {
				continue
			}
			t.Run(fmt.Sprintf("%s/%s", p, c.name), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					q := runSplit(t, 1, p, 0, c.rates, 88<<20, 40<<20, func(l *sharelab.Lab) { l.Silence(c.silent, time.Hour) })
					other := q.said[1-c.silent]
					said, at := other.get()
					if len(said) != 1 || said[0] != ReasonPeerStalled {
						t.Fatalf("the other side said %q, want %s once", other, ReasonPeerStalled)
					}
					d := at[0] - q.actAt
					t.Logf("QUIET\t%s\t%s\t%.1f\t%.1f", p, c.name, d.Seconds(), (q.lastByte - q.actAt).Seconds())
					if d > 24*time.Second || c.silent == sharelab.Sender && d < stallWant-time.Second {
						t.Errorf("said %v after the stop, want 15 to 24 s", d)
					}
					if quiet := at[0] - q.lastCount; c.silent == sharelab.Receiver && quiet < stallWant {
						t.Errorf("said %v after the receiver's last count, want 15 s or more", quiet)
					}
					if q.rerr == nil || q.serr == nil {
						t.Errorf("a share whose one side is gone: accept %v, run %v; want both to end with an error", q.rerr, q.serr)
					}
				})
			})
		}
	}
}

// liveShare is a share whose sides both live, to a receiver at 0.5 MB/s: it
// completes and says nothing of the network on either side.
func liveShare(t *testing.T, seed uint64, p sharelab.Path, loss float64, act func(l *sharelab.Lab)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		q := runSplit(t, seed, p, loss, [2]int64{8 << 20, 512 << 10}, 80<<20, 20<<20, act)
		if q.rerr != nil || q.serr != nil {
			t.Fatalf("accept %v, run %v", q.rerr, q.serr)
		}
		for side, l := range q.said {
			if l.String() != "" {
				t.Errorf("side %d (0: the sender) of a share whose both sides live said %q, want nothing", side, l)
			}
		}
	})
}

// senderMoved is the sender's phone changing networks: its connections end,
// and nothing of it passes for 5 s.
func senderMoved(l *sharelab.Lab) {
	l.Silence(sharelab.Sender, 5*time.Second)
	l.CutTCP(sharelab.Sender)
}

// lineFilled is the receiver's line with a queue of 1.5 s each way: a new
// session takes 6 round trips of 3 s.
func lineFilled(l *sharelab.Lab) { l.Queue(sharelab.Receiver, 1500*time.Millisecond) }

// TestLiveDeviceIsNeverCalledStopped: a share on a line of 0.5 MB/s that
// loses 1 or 3 % of its packets, with as much on its way as on a line that
// stopped, says nothing of its network on either side and completes, also
// when mid-transfer the direct path is lost, the sender changes networks,
// both sides' connections end and nothing passes for 3 s (the relay
// restarts), or the receiver's line fills its queue.
func TestLiveDeviceIsNeverCalledStopped(t *testing.T) {
	t.Parallel()
	first, n := sharelab.Seeds()
	for _, p := range sharelab.Paths {
		for _, loss := range []float64{0.01, 0.03} {
			for _, c := range []struct {
				name string
				act  func(l *sharelab.Lab)
			}{
				{"steady", nil},
				{"direct-lost", (*sharelab.Lab).CutDirect},
				{"sender-moved", senderMoved},
				{"relay-restart", func(l *sharelab.Lab) {
					for side := range 2 {
						l.Silence(side, 3*time.Second)
						l.CutTCP(side)
					}
				}},
				{"line-filled", lineFilled},
			} {
				if c.name == "direct-lost" && p != sharelab.Direct {
					continue
				}
				if !allCells && (loss < 0.03 || c.name != "direct-lost" && c.name != "relay-restart" && p != sharelab.RelayTCP) {
					continue
				}
				for seed := first; seed < first+n; seed++ {
					t.Run(fmt.Sprintf("%s/loss-%g/%s/%d", p, loss*100, c.name, seed), func(t *testing.T) { liveShare(t, seed, p, loss, c.act) })
				}
			}
		}
	}
}

// TestDrainingReceiverIsNotCalledStopped: the sender changes networks where
// UDP is blocked. Its old sessions are over, and the receiver opens no new
// one until it took the 32 MiB the relay holds of them, for a minute: the
// receiver's asks tell the sender meanwhile that it is there, and the sender
// says nothing. No packet is lost: a loss can let a new session through
// early, which tells the sender the same and hides an ask that does not.
func TestDrainingReceiverIsNotCalledStopped(t *testing.T) {
	t.Parallel()
	liveShare(t, 1, sharelab.RelayTCP, 0, senderMoved)
}
